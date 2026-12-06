"""Services of the lab on a fake database (KOSTRA B5 section 5 item 3): the new routes, the codes 400, 401, 403, 404
and 413, the upload cap and the report that runs three subprocesses, one report at a time.

The handlers run in process (no sockets); internal calls between services go to the same in-process handlers.
The fake database holds a small seeded level of lab/seed.py and runs the named statements of lab/services.py; it
returns the Python types psycopg2 returns for the real column types (package B5c: extract() is numeric, a Decimal).
"""
import ast
from contextlib import contextmanager
import copy
from decimal import Decimal
import gzip
import hashlib
import http.client
import importlib.util
import io
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time
import types
from types import SimpleNamespace
import urllib.error

import pytest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))

SMALL = {"products": 30, "customers": 5, "employees": 3, "documents": 4, "orders": 6, "carts": 2}
CREATED_UNIX = 1795397963.65049  # The creation time of the fake's first document (any time does).
EPOCH = re.compile(r"(?i)extract\(epoch from (?:now\(\) - )?\w+\)(::double precision)?")
# The worker's heartbeat age that the health check of orders reads (a statement inline in lab/services.py).
HEARTBEAT_AGE = "SELECT EXTRACT(EPOCH FROM now() - updated_at)::double precision FROM worker_heartbeat WHERE id=1"


def psycopg2_epoch(sql, seconds):
    """What psycopg2 returns for the item extract(epoch FROM ...) of `sql`: PostgreSQL 14 and later (Debian 12 has 15)
    type extract() numeric, which psycopg2 returns as decimal.Decimal with six decimals; cast to double precision it
    is a float."""
    item = EPOCH.search(sql)
    assert item, sql  # A statement of another form needs its own type here.
    return float(seconds) if item[1] else Decimal(f"{seconds:.6f}")


def load_services(monkeypatch):
    try:
        import psycopg2  # noqa: F401  The guest has it; the collection host does not.
    except ImportError:
        stub, errors, pool = (types.ModuleType(n) for n in ("psycopg2", "psycopg2.errors", "psycopg2.pool"))
        stub.Error = type("Error", (Exception,), {})
        stub.OperationalError = type("OperationalError", (stub.Error,), {})
        errors.QueryCanceled = type("QueryCanceled", (stub.OperationalError,), {})
        pool.ThreadedConnectionPool = object
        pool.PoolError = type("PoolError", (stub.Error,), {})  # psycopg2.pool: getconn of a full pool.
        stub.errors, stub.pool = errors, pool
        for module in (stub, errors, pool):
            monkeypatch.setitem(sys.modules, module.__name__, module)
    spec = importlib.util.spec_from_file_location("lab_services_v5_under_test", LAB / "services.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeDatabase:
    """The lab tables as Python data; each named statement of lab/services.py has a handler. A statement without
    one fails the test. A transaction that raises is rolled back."""

    def __init__(self, s, data):
        self.tables = {"products": {r[0]: r for r in data["products"]},
                       "employees": {r[0]: r[3] for r in data["employees"]},
                       "cart": {}, "orders": {}, "items": {}, "documents": {}}
        t = self.tables
        self.statements = []
        self.handlers = {
            "SELECT 1": lambda: [(1,)],
            HEARTBEAT_AGE: lambda: [(psycopg2_epoch(HEARTBEAT_AGE, 1.0),)],
            s.SQL_PRODUCT_PAGE: lambda limit, offset: self.products()[offset:offset + limit],
            s.SQL_PRODUCT_COUNT: lambda: [(len(t["products"]),)],
            s.SQL_PRODUCT_SEARCH: lambda pattern, limit, offset: self.products(pattern)[offset:offset + limit],
            s.SQL_PRODUCT_SEARCH_COUNT: lambda pattern: [(len(self.products(pattern)),)],
            s.SQL_PRODUCT: lambda pid: [tuple(t["products"][pid][i] for i in (0, 1, 4, 2, 3))]
            if pid in t["products"] else [],
            s.SQL_PRICES: lambda ids: [(i, t["products"][i][4]) for i in sorted(ids) if i in t["products"]],
            s.SQL_PRODUCT_EXISTS: lambda pid: [(1,)] if pid in t["products"] else [],
            s.SQL_EMPLOYEE: lambda user: [(t["employees"][user],)] if user in t["employees"] else [],
            s.SQL_CART: lambda user: [(pid, q, t["products"][pid][4]) for (u, pid), q in sorted(t["cart"].items())
                                      if u == user],
            s.SQL_CART_ADD: self.cart_add,
            s.SQL_CART_ITEMS: lambda user: [(pid, q) for (u, pid), q in sorted(t["cart"].items()) if u == user],
            s.SQL_CART_CLEAR: lambda user: [t["cart"].pop(k) for k in [k for k in t["cart"] if k[0] == user]] and [],
            s.SQL_ORDER: self.order_add,
            s.SQL_ORDER_ITEM: lambda oid, pid, q, price: t["items"].update({(oid, pid): (q, price)}),
            s.SQL_ORDER_LIST: self.order_list,
            s.SQL_DOC_PAGE: lambda limit, offset: [(i, *t["documents"][i][:3],
                                                    psycopg2_epoch(s.SQL_DOC_PAGE, t["documents"][i][4]))
                                                   for i in sorted(t["documents"], reverse=True)][offset:offset + limit],
            s.SQL_DOC_COUNT: lambda: [(len(t["documents"]),)],
            s.SQL_DOC: lambda did: [(did, t["documents"][did][0], t["documents"][did][2], t["documents"][did][3])]
            if did in t["documents"] else [],
            s.SQL_DOC_ADD: self.document_add,
        }

    def products(self, pattern=None):
        text = None if pattern is None else re.sub(r"\\(.)", r"\1", pattern[1:-1]).lower()
        return [(r[0], r[1], r[4]) for _, r in sorted(self.tables["products"].items())
                if text is None or text in r[1].lower()]

    def cart_add(self, user, pid, quantity):
        cart = self.tables["cart"]
        total = cart.get((user, pid), 0) + quantity
        if total > 20:
            return []
        cart[(user, pid)] = total
        return [(total,)]

    def order_add(self, user, total):
        oid = max(self.tables["orders"], default=0) + 1
        self.tables["orders"][oid] = [user, total, "pending"]
        return [(oid,)]

    def order_list(self, user):
        rows = []
        for oid in sorted((o for o, row in self.tables["orders"].items() if row[0] == user), reverse=True)[:50]:
            _, total, status = self.tables["orders"][oid]
            lines = sorted((pid, q, p) for (o, pid), (q, p) in self.tables["items"].items() if o == oid)
            rows += [(oid, total, status, *line) for line in lines] or [(oid, total, status, None, None, None)]
        return rows

    def document_add(self, name, owner, size, digest):
        did = max(self.tables["documents"], default=0) + 1
        self.tables["documents"][did] = (name, owner, size, digest, CREATED_UNIX + did - 1)  # created_at as unix time
        return [(did,)]

    @contextmanager
    def transaction(self):
        saved = copy.deepcopy(self.tables)
        cursor = SimpleNamespace(rows=[], rowcount=0)

        def execute(sql, params=()):
            self.statements.append(sql)
            cursor.rows = list(self.handlers[sql](*params) or [])
            cursor.rowcount = len(cursor.rows)
        cursor.execute = execute
        cursor.fetchone = lambda: cursor.rows.pop(0) if cursor.rows else None
        cursor.fetchall = lambda: [cursor.rows.pop(0) for _ in list(cursor.rows)]
        try:
            yield cursor
        except BaseException:
            self.tables.clear()
            self.tables.update(saved)
            raise


@pytest.fixture
def lab(monkeypatch, tmp_path):
    import seed  # lab/seed.py is new in B5: imported here, so that this file collects on older code.
    s = load_services(monkeypatch)
    monkeypatch.setattr(s, "SECRET", b"lab-test-secret")
    for name, path in (("DATA", tmp_path), ("DOCS", tmp_path / "docs"), ("REPORTS", tmp_path / "reports"),
                       ("SPOOL", tmp_path / "spool"), ("LOGS", tmp_path / "logs"),
                       ("DOCS_LOG", tmp_path / "logs/docs.log")):
        monkeypatch.setattr(s, name, path)
    for directory in ("docs", "reports", "logs", "spool/queued", "spool/running", "spool/failed"):
        (tmp_path / directory).mkdir(parents=True)
    monkeypatch.setattr(seed, "SIZES", SMALL)
    data = seed.generate(7, iterations=1000)
    db = FakeDatabase(s, data)
    monkeypatch.setattr(s, "database", db.transaction)
    internal = []

    def fetch(service, path, token="", rid=""):
        internal.append((service, path.split("?")[0]))
        status, body, _ = call(s, service, "GET", path, token=token)
        if status >= 400:
            raise urllib.error.HTTPError(f"http://127.0.0.1:{s.PORTS[service]}{path}", status, "fake", {}, None)
        return body
    monkeypatch.setattr(s, "fetch", fetch)
    lab = SimpleNamespace(s=s, db=db, data=data, internal=internal, tmp=tmp_path)
    lab.call = lambda *a, **k: call(s, *a, **k)
    lab.customer = lab.call("auth", "POST", "/api/auth/token", body={"user": "zakaznik0001"})[1]["token"]
    employee = data["employees"][0][0]
    lab.employee = lab.call("auth", "POST", "/api/auth/login",
                            body={"user": employee, "password": seed.employee_password(employee)})[1]["token"]
    internal.clear()
    return lab


def call(s, service, method, path, token=None, body=None, raw=None, length=None):
    """(status, body, headers) of one request to the handler of `service`, without a socket."""
    handler = s.Handler.__new__(s.Handler)
    data = raw if raw is not None else b"" if body is None else json.dumps(body).encode()
    headers = http.client.HTTPMessage()
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if data or length is not None:
        headers["Content-Length"] = str(len(data) if length is None else length)
    handler.headers, handler.rfile, handler.wfile = headers, io.BytesIO(data), io.BytesIO()
    handler.server = SimpleNamespace(service=service)
    handler.command, handler.path, handler.request_version = method, path, "HTTP/1.1"
    handler.requestline, handler.client_address, handler.close_connection = f"{method} {path} HTTP/1.1", ("127.0.0.1", 0), False
    handler.handle_api(method)
    head, _, payload = handler.wfile.getvalue().partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    reply = dict(line.split(": ", 1) for line in lines[1:])
    return int(lines[0].split()[1]), json.loads(payload) if reply["Content-Type"] == "application/json" else payload, reply


TOKENS = {"none": None, "customer": "customer", "employee": "employee", "bad": "bad"}


@pytest.mark.parametrize("service,method,path,who,body,status", [
    ("catalog", "GET", "/api/catalog?size=0", "none", None, 400),
    ("catalog", "GET", "/api/catalog?size=101", "none", None, 400),
    ("catalog", "GET", "/api/catalog?page=x", "none", None, 400),
    ("catalog", "GET", "/api/catalog?q=", "none", None, 400),
    ("catalog", "GET", "/api/catalog?page=1&page=2", "none", None, 400),
    ("catalog", "GET", "/api/catalog/999999", "none", None, 404),
    ("catalog", "GET", "/api/catalog/abc", "none", None, 400),
    ("catalog", "GET", "/api/catalog/prices?ids=1,1", "none", None, 400),
    ("auth", "POST", "/api/auth/login", "none", {"user": "zamestnanec001", "password": "wrong"}, 401),
    ("auth", "POST", "/api/auth/login", "none", {"user": "nobody", "password": "wrong"}, 401),
    ("auth", "POST", "/api/auth/login", "none", {"user": "zamestnanec001"}, 400),
    ("orders", "GET", "/api/cart", "none", None, 401),
    ("orders", "GET", "/api/cart", "bad", None, 401),
    ("orders", "POST", "/api/cart", "customer", {"product_id": 999999, "quantity": 1}, 404),
    ("orders", "POST", "/api/cart", "customer", {"product_id": 1, "quantity": 0}, 400),
    ("orders", "POST", "/api/cart", "customer", {"product_id": 1, "quantity": 21}, 400),
    ("orders", "POST", "/api/orders", "customer", {"cart": True}, 400),
    ("orders", "POST", "/api/orders", "customer", {"product_id": 999999, "quantity": 1}, 404),
    ("orders", "POST", "/api/orders", "customer", {"product_id": 1, "quantity": True}, 400),
    ("docs", "GET", "/api/docs", "none", None, 401),
    ("docs", "GET", "/api/docs", "customer", None, 403),
    ("docs", "GET", "/api/docs?size=500", "employee", None, 400),
    ("docs", "GET", "/api/docs/999999", "employee", None, 404),
    ("docs", "GET", "/api/reports/20260101T000000000000Z-00000000", "employee", None, 404),
    ("docs", "POST", "/api/reports", "employee", {}, 400),
    ("docs", "GET", "/api/unknown", "employee", None, 404),
])
def test_bad_requests_get_their_status(lab, service, method, path, who, body, status):
    token = {"customer": lab.customer, "employee": lab.employee, "bad": lab.customer + "x"}.get(who)
    assert lab.call(service, method, path, token=token, body=body)[0] == status


def test_catalog_pages_searches_and_details(lab):
    status, page, _ = lab.call("catalog", "GET", "/api/catalog?page=2&size=3")
    assert status == 200 and [p["id"] for p in page["products"]] == [4, 5, 6] and page["total"] == SMALL["products"]
    assert lab.call("catalog", "GET", "/api/catalog")[1]["size"] == lab.s.PAGE_SIZE
    word = lab.data["products"][0][1].split()[1]  # A noun of the first product's name.
    status, found, _ = lab.call("catalog", "GET", f"/api/catalog?q={word.lower()}&size=100")
    expected = [r[0] for r in lab.data["products"] if word.lower() in r[1].lower()]
    assert status == 200 and [p["id"] for p in found["products"]] == expected and found["total"] == len(expected)
    status, product, _ = lab.call("catalog", "GET", "/api/catalog/1")
    assert status == 200 and product == dict(zip(("id", "name", "category", "description", "price_cents"),
                                                  [lab.data["products"][0][i] for i in (0, 1, 2, 3, 4)]))
    assert lab.s.like_pattern("50%_a\\") == "%50\\%\\_a\\\\%"


def test_employee_logs_in_with_the_seeded_password_and_customer_tokens_stay_passwordless(lab):
    status, reply, _ = lab.call("auth", "GET", "/api/auth/check", token=lab.employee)
    assert status == 200 and reply == {"user": "zamestnanec001", "role": "employee"}
    assert lab.call("auth", "GET", "/api/auth/check", token=lab.customer)[1] == {"user": "zakaznik0001",
                                                                                  "role": "customer"}


def test_cart_is_ordered_with_its_items_in_one_catalog_call(lab):
    for product_id, quantity in ((3, 2), (1, 1), (3, 1)):
        status, cart, _ = lab.call("orders", "POST", "/api/cart", token=lab.customer,
                                   body={"product_id": product_id, "quantity": quantity})
        assert status == 200
    price = {r[0]: r[4] for r in lab.data["products"]}
    assert cart["items"] == [{"product_id": 1, "quantity": 1, "price_cents": price[1]},
                             {"product_id": 3, "quantity": 3, "price_cents": price[3]}]
    lab.internal.clear()
    status, order, _ = lab.call("orders", "POST", "/api/orders", token=lab.customer, body={"cart": True})
    assert status == 201 and order["items"] == 2 and order["total_cents"] == price[1] + 3 * price[3]
    assert lab.internal == [("auth", "/api/auth/check"), ("catalog", "/api/catalog/prices")]
    assert lab.call("orders", "GET", "/api/cart", token=lab.customer)[1] == {"items": [], "total_cents": 0}
    status, orders, _ = lab.call("orders", "GET", "/api/orders", token=lab.customer)
    assert orders["orders"][0] == {"id": order["id"], "total_cents": order["total_cents"], "status": "pending",
                                   "items": [{"product_id": 1, "quantity": 1, "price_cents": price[1]},
                                             {"product_id": 3, "quantity": 3, "price_cents": price[3]}]}


def test_single_product_order_keeps_its_old_form(lab):
    lab.call("orders", "POST", "/api/cart", token=lab.customer, body={"product_id": 2, "quantity": 1})
    lab.internal.clear()
    status, order, _ = lab.call("orders", "POST", "/api/orders", token=lab.customer,
                                body={"product_id": 1, "quantity": 2, "cart": False})
    assert status == 201 and order["status"] == "pending" and order["items"] == 1
    assert order["total_cents"] == 2 * lab.data["products"][0][4]
    assert lab.internal == [("auth", "/api/auth/check"), ("catalog", "/api/catalog/1")]
    assert lab.call("orders", "GET", "/api/cart", token=lab.customer)[1]["items"] != []  # The cart stays.


def test_documents_upload_list_download_and_log(lab):
    content = b"%PDF-1.7 lab document\n" * 10
    status, doc, _ = lab.call("docs", "POST", "/api/docs?name=zmluva-9999.pdf", token=lab.employee, raw=content)
    assert status == 201 and doc["bytes"] == len(content)
    assert (lab.tmp / "docs" / f"{doc['id']}.bin").read_bytes() == content
    status, listing, _ = lab.call("docs", "GET", "/api/docs?size=2", token=lab.employee)
    assert status == 200 and listing["documents"][0]["id"] == doc["id"] and listing["total"] == 1
    status, data, headers = lab.call("docs", "GET", f"/api/docs/{doc['id']}", token=lab.employee)
    assert status == 200 and data == content and headers["X-Document-SHA256"] == doc["sha256"]
    log = [json.loads(line) for line in (lab.tmp / "logs/docs.log").read_text().splitlines()]
    assert [(e["action"], e["status"]) for e in log] == [("upload", 201), ("list", 200), ("download", 200)]


def test_document_list_replies_200_with_the_creation_time_as_a_json_number(lab):
    """The lab test on the VM got 400 for every document list of profile corp (package B5c): PostgreSQL 15 returned
    extract(epoch ...) as numeric, psycopg2 as a Decimal, json.dumps refused it and handle_api answered 400."""
    status, doc, _ = lab.call("docs", "POST", "/api/docs?name=smernica-0001.pdf", token=lab.employee, raw=b"x" * 64)
    assert status == 201
    status, listing, headers = lab.call("docs", "GET", "/api/docs?page=1&size=20", token=lab.employee)  # As corp asks.
    assert status == 200 and headers["Content-Type"] == "application/json"
    created = listing["documents"][0]["created_unix"]
    assert type(created) is float and created == CREATED_UNIX


# The guard (package B5c): no SQL value of the lab that psycopg2 reads may be numeric, which psycopg2 returns as
# decimal.Decimal and json.dumps refuses. Numeric are: extract() since PostgreSQL 14, avg() of integers, sum() of
# bigint, round(), trunc(), div(), ceil() and floor() of numeric, to_number(), the statistical aggregates, a decimal
# literal or one with an exponent (1e3 is numeric too), and the type numeric (decimal) itself. The guard does not know
# the types of the columns or the arguments, so every such call, literal or type name must be cast to a float or an
# integer type, itself or an expression around it, by :: or by CAST(... AS type) (also sum() of integer, which is
# bigint: the cast costs nothing and keeps the rule simple). Statements are read in any case of their keywords
# (finding F3 of the B5c verification, package B10).
NUMERIC_CALL = re.compile(r"(?i)\b(extract|avg|sum|round|trunc|div|ceil|ceiling|floor|to_number|stddev\w*|variance"
                          r"|var_pop|var_samp|percentile_cont|percentile_disc)\s*\(")
NUMERIC_TYPE = re.compile(r"(?i)\b(numeric|decimal)\b")
NUMERIC_LITERAL = re.compile(r"(?<![\w.])((?:\d+\.\d*|\.\d+)(?:[eE][+-]?\d+)?|\d+[eE][+-]?\d+)(?![\w.])")
NUMBER_TYPES = r"(double precision|float8|float4|real|bigint|int8|integer|int4|smallint|int2|int)\b"
NUMBER_CAST = re.compile(r"(?i)\s*::\s*" + NUMBER_TYPES)
CAST_CALL = re.compile(r"(?i)\bCAST\s*$")  # CAST( ... AS type): what precedes its parenthesis,
CAST_TO_NUMBER = re.compile(r"(?is).*\bAS\s+" + NUMBER_TYPES + r"\s*$")  # and how its content ends.
SQL_START = re.compile(r"(?i)\s*\(?\s*(SELECT|INSERT|UPDATE|DELETE|WITH)\b")


def uncast_numeric(sql):
    """The parts of `sql` whose value PostgreSQL may type numeric with no cast to a float or an integer type right
    after them, after a parenthesis around them or by a CAST(... AS type) around them (quoted literals left out)."""
    text = re.sub(r"'(?:[^']|'')*'", "''", sql)
    pairs, opened = [], []
    for i, char in enumerate(text):
        if char == "(":
            opened.append(i)
        elif char == ")" and opened:
            pairs.append((opened.pop(), i))
    parts = [m.span() for pattern in (NUMERIC_TYPE, NUMERIC_LITERAL) for m in pattern.finditer(text)]
    for m in NUMERIC_CALL.finditer(text):
        parts.append((m.start(), next((c for o, c in pairs if o == m.end() - 1), len(text) - 1) + 1))

    def cast(end):
        return NUMBER_CAST.match(text, end) is not None

    def cast_as(opening, closing):
        return CAST_CALL.search(text[:opening]) is not None and CAST_TO_NUMBER.match(text[opening + 1:closing])
    return sorted(text[a:b] for a, b in parts if not cast(b) and not any(
        o < a and b <= c and (cast(c + 1) or cast_as(o, c)) for o, c in pairs))


def psycopg2_statements():
    """{file: [statement]} of every lab module that imports psycopg2 (today lab/services.py; guest_state.py and
    udalosti.py run psql and parse its text): every string constant that starts a statement, in any case of its
    keywords, docstrings left out."""
    found = {}
    for path in sorted(LAB.glob("*.py")):
        tree = ast.parse(path.read_text())
        modules = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        modules |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
        if not any(name.split(".")[0] == "psycopg2" for name in modules):
            continue
        docstrings = {id(node.body[0].value) for node in ast.walk(tree)
                      if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body
                      and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Constant)}
        found[path.name] = [node.value for node in ast.walk(tree)
                            if isinstance(node, ast.Constant) and isinstance(node.value, str)
                            and id(node) not in docstrings and SQL_START.match(node.value)]
    return found


def test_no_sql_value_the_lab_reads_through_psycopg2_can_be_numeric():
    # The guard finds what it must: the document list of B5b, the aggregates, a literal, a cast to numeric.
    assert uncast_numeric("SELECT id, name, owner, bytes, extract(epoch FROM created_at) FROM documents") == [
        "extract(epoch FROM created_at)"]
    assert uncast_numeric("SELECT avg(price_cents), sum(total_cents::bigint) FROM orders") == [
        "avg(price_cents)", "sum(total_cents::bigint)"]
    assert uncast_numeric("SELECT round(price_cents / 100.0, 2), CAST(quantity AS numeric) FROM x") == [
        "100.0", "numeric", "round(price_cents / 100.0, 2)"]
    for good in ("SELECT extract(epoch FROM created_at)::double precision FROM documents",
                 "SELECT coalesce(extract(epoch FROM max(created_at)), 0)::float8, sum(quantity)::bigint FROM x",
                 "SELECT (price_cents * 0.9)::integer FROM products WHERE name ILIKE '%1.5%'"):
        assert uncast_numeric(good) == [], good
    statements = psycopg2_statements()  # A new module that imports psycopg2 is read as well.
    module = ast.parse((LAB / "services.py").read_text())
    named = {node.targets[0].id: ast.literal_eval(node.value) for node in module.body
             if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "").startswith("SQL_")}
    assert "SQL_DOC_PAGE" in named and set(named.values()) <= set(statements["services.py"])
    assert {sql: uncast_numeric(sql) for sqls in statements.values() for sql in sqls if uncast_numeric(sql)} == {}
    assert HEARTBEAT_AGE in statements["services.py"]  # The inline statements are read too.
    schema = "\n".join(line.split("--", 1)[0] for line in (LAB / "schema.sql").read_text().splitlines())
    assert NUMERIC_TYPE.findall(schema) == []  # No column is numeric.


@pytest.mark.parametrize("sql, uncast", [
    ("select id, extract(epoch from created_at) from documents", ["extract(epoch from created_at)"]),
    ("SELECT to_number(code, '9999') FROM x", ["to_number(code, '')"]),
    ("SELECT 1e3, 2.5E-2, .5e1 FROM x", [".5e1", "1e3", "2.5E-2"]),
    ("SELECT CAST(extract(epoch FROM created_at) AS double precision), CAST(sum(q) AS bigint) FROM x", []),
    ("SELECT cast(to_number(code, '9') as integer), 1e3::float8 FROM x", []),
    ("SELECT CAST(quantity AS numeric), CAST(extract(epoch FROM t) AS text) FROM x",
     ["extract(epoch FROM t)", "numeric"]),
], ids=["lowercase", "to_number", "exponent", "cast_as", "cast_as_lowercase", "cast_as_other_type"])
def test_the_guard_reads_every_case_to_number_exponents_and_cast_as(tmp_path, monkeypatch, sql, uncast):
    """Finding F3 of the B5c verification (package B10): the guard reads a statement whatever the case of its keywords,
    to_number() and literals with an exponent are numeric, and CAST(... AS a float or an integer type) casts what it
    holds (to text or to numeric it does not). A module of the lab (here one in tmp_path) that imports psycopg2 is read
    with its lowercase statements."""
    assert uncast_numeric(sql) == uncast
    (tmp_path / "module.py").write_text(f"import psycopg2\nQUERY = {sql.lower()!r}\n")
    monkeypatch.setattr(sys.modules[__name__], "LAB", tmp_path)
    assert psycopg2_statements() == {"module.py": [sql.lower()]}


@pytest.mark.parametrize("size,status", [(1024, 201), (1025, 413)])
def test_upload_cap_is_checked_before_the_body_is_read(lab, monkeypatch, size, status):
    assert lab.s.MAX_DOCUMENT == 8 << 20  # KOSTRA B5: 8 MiB; the boundary is tried on a smaller cap.
    monkeypatch.setattr(lab.s, "MAX_DOCUMENT", 1024)
    raw = b"x" * size if status == 201 else b""  # A refused upload is answered without reading its body.
    assert lab.call("docs", "POST", "/api/docs?name=big.bin", token=lab.employee, raw=raw, length=size)[0] == status
    assert len(list((lab.tmp / "docs").iterdir())) == (status == 201)


def queued(lab):
    status, reply, _ = lab.call("docs", "POST", "/api/reports", token=lab.employee)
    assert status == 202 and reply["status"] == "queued"
    return reply["report"]


def fake_psql(calls, rc=0):
    """subprocess.run in which psql (absent on the host) writes the CSV of its \\copy; other stages run for real."""
    real = subprocess.run

    def run(argv, **kw):
        calls.append(argv[0])
        if argv[0] == "psql":
            if rc == 0:
                target = re.search(r"TO '([^']+)'", argv[-1])[1]
                Path(target).write_text("2,zakaznik0002,500,completed,2026-01-01,1\n"
                                        "1,zakaznik0001,900,completed,2026-01-01,2\n")
            return subprocess.CompletedProcess(argv, rc, "", "" if rc == 0 else "psql: error: connection refused")
        return real(argv, **kw)
    return run


def test_report_runs_three_subprocesses_and_one_report_at_a_time(lab, capsys):
    first, second, third = queued(lab), queued(lab), queued(lab)
    assert lab.call("docs", "GET", f"/api/reports/{first}", token=lab.employee)[1]["status"] == "queued"
    calls = []
    done = lab.s.report_round(run=fake_psql(calls))
    assert calls == ["psql", "bash", "install"] and done["report"] == first and done["rows"] == 2
    with gzip.open(lab.tmp / "reports" / f"{first}.csv.gz", "rt") as stream:  # Sorted by the total, descending.
        assert [line.split(",")[0] for line in stream.read().splitlines()] == ["1", "2"]
    assert lab.call("docs", "GET", f"/api/reports/{second}", token=lab.employee)[1]["status"] == "queued"
    assert lab.call("docs", "GET", f"/api/reports/{first}", token=lab.employee)[1]["status"] == "done"
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["report"] == first
    order = [lab.s.report_round(run=fake_psql(calls))["report"] for _ in range(2)]
    assert order == [second, third] and lab.s.report_round(run=fake_psql(calls)) is None  # In request order.


def test_failed_report_stage_stops_the_report_and_prints_the_worker_error(lab, capsys):
    report = queued(lab)
    calls = []
    assert lab.s.report_round(run=fake_psql(calls, rc=2)) == {"report": report, "failed": "select"}
    assert calls == ["psql"] and (lab.tmp / "spool/failed" / f"{report}.json").exists()
    assert capsys.readouterr().out.startswith(lab.s.WORKER_ERROR + f"report {report} stage select: exit 2")
    assert lab.s.report_round(run=fake_psql(calls)) is None  # Nothing else is queued.


@pytest.mark.parametrize("rc,stderr,code", [
    (0, "", 0),
    (2, "psql: error: connection to server on socket failed: No such file or directory", 75),
    (1, "ERROR:  canceling statement due to lock timeout", 75),
    (1, "ERROR:  permission denied for table products", 1),
])
def test_maintenance_vacuums_compresses_the_document_log_and_reports_its_outcome(lab, capsys, rc, stderr, code):
    (lab.tmp / "logs/docs.log").write_text('{"action": "list"}\n')
    real, calls = subprocess.run, []

    def run(argv, **kw):
        calls.append(argv)
        if argv[0] == "psql":
            return subprocess.CompletedProcess(argv, rc, "", stderr)
        return real(argv, **kw)
    assert lab.s.udrzba(run=run) == code
    assert calls[0][-1].startswith("VACUUM (ANALYZE) products") and calls[1][0] == "gzip"
    compressed = list((lab.tmp / "logs").glob("docs-*.log.gz"))
    assert len(compressed) == 1 and not (lab.tmp / "logs/docs.log").exists()
    assert json.loads(capsys.readouterr().out)["vacuum_rc"] == rc


def test_worker_pause_is_drawn_from_0_8_to_1_2_seconds(lab, monkeypatch):
    waits = []

    class Event(threading.Event):
        def wait(self, timeout=None):  # No real pause; the fifth one stops the worker.
            waits.append(timeout)
            if len(waits) == 5:
                self.set()
            return self.is_set()

    @contextmanager
    def database():
        yield SimpleNamespace(execute=lambda sql: None, rowcount=0)
    monkeypatch.setattr(lab.s.threading, "Event", Event)
    monkeypatch.setattr(lab.s, "database", database)
    handlers = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
    try:
        lab.s.worker()
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)
    assert len(waits) == 5 and all(.8 <= w <= 1.2 for w in waits) and len(set(waits)) == 5


def test_the_worker_runs_a_report_at_most_every_4_to_6_seconds_and_completes_orders_in_every_round(lab, monkeypatch):
    """Q116 (package B25): every round completes pending orders after PAUSE_S as before, but runs a queued report only
    once REPORT_PAUSE_S, drawn anew after each report that ran, has passed since that one ended; a round that found no
    report queued leaves the next round free to run one."""
    now, waits, rounds, reports = [0.], [], [], []

    class Event(threading.Event):
        def wait(self, timeout=None):  # No real pause: the clock jumps by it; the 60th one stops the worker.
            waits.append(timeout)
            now[0] += timeout
            if len(waits) == 60:
                self.set()
            return self.is_set()

    @contextmanager
    def database():
        rounds.append(now[0])
        yield SimpleNamespace(execute=lambda sql: None, rowcount=0)

    def report_round():
        reports.append(now[0])
        return None if len(reports) == 3 else {"report": f"r{len(reports)}"}  # The third round found none queued.
    monkeypatch.setattr(lab.s.threading, "Event", Event)
    monkeypatch.setattr(lab.s, "database", database)
    monkeypatch.setattr(lab.s, "report_round", report_round)
    handlers = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
    try:
        lab.s.worker(clock=lambda: now[0])
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)
    assert len(rounds) == len(waits) == 60 and all(.8 <= w <= 1.2 for w in waits)
    assert lab.s.REPORT_PAUSE_S == (4., 6.) and 10 <= len(reports) < 20
    for i in range(len(reports) - 1):  # The round after a report waits it out; the third found none queued.
        assert (reports[i + 1] - reports[i] <= 1.2) if i == 2 else (4. <= reports[i + 1] - reports[i] <= 6. + 1.2)


def test_the_pause_of_a_report_is_drawn_anew_after_each_and_counted_from_its_end(lab, monkeypatch):
    """Q116 (package B25), the second finding of the ninth verification of G0: each report that ran draws its own
    pause from REPORT_PAUSE_S after it ended, so with reports of 3 s the next report starts at least that pause after
    the end of the one before (and at most one round later), and the drawn pauses differ; a pause drawn once before
    the loop, or counted from the start of a report, fails here."""
    now, waits, reports, draws = [0.], [], [], []

    class Event(threading.Event):
        def wait(self, timeout=None):  # No real pause: the clock jumps by it; the 80th one stops the worker.
            waits.append(timeout)
            now[0] += timeout
            if len(waits) == 80:
                self.set()
            return self.is_set()

    @contextmanager
    def database():
        yield SimpleNamespace(execute=lambda sql: None, rowcount=0)

    def report_round():
        started = now[0]
        now[0] += 3.  # Every report lasts 3 s.
        reports.append((started, now[0]))
        return {"report": f"r{len(reports)}"}
    uniform = lab.s.random.uniform

    def drawn(low, high):
        value = uniform(low, high)
        if (low, high) == lab.s.REPORT_PAUSE_S:
            draws.append(value)
        return value
    monkeypatch.setattr(lab.s.threading, "Event", Event)
    monkeypatch.setattr(lab.s, "database", database)
    monkeypatch.setattr(lab.s, "report_round", report_round)
    monkeypatch.setattr(lab.s.random, "uniform", drawn)
    handlers = {number: signal.getsignal(number) for number in (signal.SIGTERM, signal.SIGINT)}
    try:
        lab.s.worker(clock=lambda: now[0])
    finally:
        for number, handler in handlers.items():
            signal.signal(number, handler)
    assert len(reports) >= 5 and len(draws) >= len(reports) - 1 and len(set(draws)) == len(draws)
    for (_, end), (start, _), pause in zip(reports, reports[1:], draws):
        assert pause <= start - end <= pause + 1.2, (end, start, pause)


def test_the_report_holds_the_newest_3000_orders_of_the_last_day(lab):
    """Q116 (package B25): the select of a report takes at most the newest 3000 orders of the last day before it joins
    their items, so a report after eshop sessions is as large, and its select as long, as in a cold group (3001 rows in
    the G2 sessions without eshop before them, up to 26 489 after eshop_high)."""
    assert ("FROM (SELECT * FROM orders WHERE created_at >= now() - interval '1 day' ORDER BY id DESC LIMIT 3000) o "
            "LEFT JOIN order_items i ON i.order_id = o.id GROUP BY 1, 2, 3, 4, 5 ORDER BY o.id DESC"
            ) in lab.s.REPORT_QUERY



# The pool waits for a connection (package B13, the lead's answer to Q74, 2026-11-25T22:15Z; package B19, the lead's
# answer to Q91, 2026-11-28T07:50Z): a request waits for a free connection of its service's pool at most the
# generator's client timeout, and after the wait fails with 503 as before; each statement still runs at most 3 s. The
# pool is the one main() builds for the service (psycopg2's ThreadedConnectionPool replaced by FakeConnections, the
# HTTP server by one whose serve_forever runs the test), so its size is the service's own.
WAIT_S = 10  # The lead's answer to Q91: the wait equals the client timeout of scripts/host_traffic.py, 10 s.
STATEMENT_S = 3  # The services' statement_timeout (Q74), which the lock of the event zamok_tabulky ends a write by.
PRODUCT = (1, "produkt", 990, "kategoria", "opis")
PRODUCT_SQL = "FROM products WHERE id="  # lab/services.py SQL_PRODUCT, the statement of a product detail.


class FakeConnections:
    """psycopg2's ThreadedConnectionPool(minconn, maxconn) as lab/services.py uses it, without PostgreSQL: getconn
    lends one of maxconn connections and raises psycopg2.pool.PoolError "connection pool exhausted" when all are out,
    as psycopg2 does; putconn takes one back. The statements of every connection go to statement(sql), which calls
    `block` first when a test sets it."""

    def __init__(self, minconn, maxconn, **connect):
        self.minconn, self.maxconn, self.connect = minconn, maxconn, connect
        self.out, self.lock, self.taken, self.statements, self.block = set(), threading.Lock(), 0, [], None

    def getconn(self):
        with self.lock:
            if len(self.out) == self.maxconn:
                raise sys.modules["psycopg2.pool"].PoolError("connection pool exhausted")
            conn = FakeConnection(self)
            self.out.add(conn)
            self.taken += 1
            return conn

    def putconn(self, conn):
        with self.lock:
            self.out.remove(conn)

    def closeall(self):
        pass

    def statement(self, sql):
        with self.lock:
            self.statements.append(sql)
        if self.block is not None:
            self.block(sql)
        return [PRODUCT] if PRODUCT_SQL in sql else []


class FakeConnection:
    """A connection of FakeConnections: a transaction as a with block (psycopg2 commits or rolls back), a cursor."""

    def __init__(self, pool):
        self.pool = pool

    def __enter__(self):
        return self

    def __exit__(self, *error):
        return False

    def cursor(self):
        return FakeCursor(self.pool)


class FakeCursor:
    def __init__(self, pool):
        self.pool, self.rows = pool, []

    def __enter__(self):
        return self

    def __exit__(self, *error):
        return False

    def execute(self, sql, params=()):
        self.rows = list(self.pool.statement(sql))

    def fetchone(self):
        return self.rows.pop(0) if self.rows else None

    def fetchall(self):
        rows, self.rows = self.rows, []
        return rows


def served(monkeypatch, service, scenario):
    """main() of `service` on FakeConnections; scenario(s, connections) runs in place of its server (of the worker's
    loop for the worker). Returns (services module, the FakeConnections main() built)."""
    s = load_services(monkeypatch)
    made = []

    def pool(minconn, maxconn, **connect):
        made.append(FakeConnections(minconn, maxconn, **connect))
        return made[-1]

    class Server:
        def __init__(self, address, handler):
            self.address = address
            s.listened = (address, getattr(type(self), "request_queue_size", None))  # The backlog it listens with.

        def serve_forever(self):
            scenario(s, made[0])
    monkeypatch.setattr(s, "ThreadedConnectionPool", pool)
    monkeypatch.setattr(s, "ThreadingHTTPServer", Server)
    monkeypatch.setattr(s, "worker", lambda: scenario(s, made[0]))
    monkeypatch.setattr(s, "SECRET", b"lab-test-secret")
    monkeypatch.setattr(sys, "argv", ["services.py", service])
    s.main()
    return s, made[0]


def test_every_http_service_listens_with_the_backlog_of_package_b15(monkeypatch):
    """Package B15 (Q80): the server of every HTTP service listens with LISTEN_BACKLOG queued connections, not the 5 of
    Python's socketserver, which overflowed in long run 17 of G2 at eshop_high (the catalog's port 8081). Package B19
    (Q91) raised it from 2048 to 16384: the busiest second at the measured throughput (1286 requests in a sliding 1 s,
    series 39 of G2) x the client's 10 s."""
    for service, port in (("catalog", 8081), ("auth", 8082), ("orders", 8083), ("docs", 8084)):
        s, _ = served(monkeypatch, service, lambda s, connections: None)
        assert s.listened == (("127.0.0.1", port), s.LISTEN_BACKLOG)
    assert s.LISTEN_BACKLOG == 16384


def test_nginx_listens_with_the_backlog_of_the_services_of_package_b19(monkeypatch):
    """Package B19 (Q91): nginx, which every request passes, listens with the services' LISTEN_BACKLOG, not nginx's
    default of 511, which overflowed when the guest stalled for 0.5 to 0.7 s (long run 35 of G2: 55 and 7 of the
    generator's connections reset after 10 s). VM a counted 1974 listen overflows over a boot that also ran series 32,
    39 and 40 and long run 33 (TcpExtListenOverflows, dokazy/B19/nstat_20261128T073632Z.txt)."""
    s = load_services(monkeypatch)
    listens = re.findall(r"^\s*listen\s+([^;]+);", (LAB / "nginx.conf").read_text(), re.M)
    assert listens == [f"8080 backlog={s.LISTEN_BACKLOG}"]


def test_the_guest_kernel_queues_follow_the_backlog_of_package_b19(monkeypatch):
    """Package B19: lab/hyptcn-lab-sysctl.conf raises net.core.somaxconn, which caps every listen backlog, and
    net.ipv4.tcp_max_syn_backlog to LISTEN_BACKLOG, and sets nothing else."""
    s = load_services(monkeypatch)
    lines = [line.split("#", 1)[0].strip() for line in (LAB / "hyptcn-lab-sysctl.conf").read_text().splitlines()]
    settings = dict((key.strip(), value.strip()) for key, value in (line.split("=", 1) for line in lines if line))
    backlog = str(s.LISTEN_BACKLOG)
    assert settings == {"net.core.somaxconn": backlog, "net.ipv4.tcp_max_syn_backlog": backlog}


@pytest.mark.parametrize("somaxconn, synbacklog, code", [
    ("16384", "16384", 0), ("4096", "16384", 1), ("16384", "4096", 1),
], ids=["applied", "somaxconn_not_applied", "syn_backlog_not_applied"])
def test_the_deployment_applies_the_kernel_queues_before_the_units_listen_and_ends_unless_sysctl_shows_them(
        tmp_path, monkeypatch, somaxconn, synbacklog, code):
    """lab/install.sh (package B19): the deployed file linked into /etc/sysctl.d/ (the guest manifest covers it),
    applied before the lab's units restart and nginx reloads, and checked against LISTEN_BACKLOG; the block runs here
    in bash with ln and sysctl as shell functions that only record, so nothing on this host is touched."""
    s = load_services(monkeypatch)
    script = (LAB / "install.sh").read_text().splitlines()
    link = "ln -sfn /opt/hyptcn-lab/hyptcn-lab-sysctl.conf /etc/sysctl.d/90-hyptcn-lab.conf"
    first = script.index(link)
    last = next(i for i in range(first, len(script)) if script[i] == "fi")
    units = "systemctl restart hyptcn-lab@auth hyptcn-lab@catalog hyptcn-lab@orders hyptcn-lab@docs hyptcn-lab@worker"
    assert first < script.index(units) < script.index("systemctl reload nginx")
    # The block runs no command but the faked ones and shell builtins (a new command there must be faked first).
    assert {line.split()[0] for line in script[first:last + 1]} == {
        "ln", "sysctl", "somaxconn=$(sysctl", "synbacklog=$(sysctl", "if", "echo", '"(lab/hyptcn-lab-sysctl.conf)"',
        "exit", "fi"}
    check = next(line for line in script[first:last + 1] if line.startswith("if "))
    assert check.count(f" != {s.LISTEN_BACKLOG} ]") == 2
    fakes = ('ln() { echo "ln $*" >> "$CALLS"; }\n'
             'sysctl() { echo "sysctl $*" >> "$CALLS"; case "$*" in *somaxconn*) echo "$SOMAXCONN";; '
             '*tcp_max_syn_backlog*) echo "$SYNBACKLOG";; esac; }\n')
    calls = tmp_path / "calls"
    block = "set -euo pipefail\n" + fakes + "\n".join(script[first:last + 1]) + "\necho done >> \"$CALLS\"\n"
    reply = subprocess.run(["bash", "-c", block], capture_output=True, text=True, timeout=30,
                           env={"PATH": "/usr/bin:/bin", "CALLS": str(calls), "SOMAXCONN": somaxconn,
                                "SYNBACKLOG": synbacklog})
    error = "" if code == 0 else (f"the guest runs with net.core.somaxconn {somaxconn} and "
                                  f"net.ipv4.tcp_max_syn_backlog {synbacklog}, not {s.LISTEN_BACKLOG} "
                                  "(lab/hyptcn-lab-sysctl.conf)\n")
    assert (reply.returncode, reply.stderr) == (code, error)
    assert calls.read_text().splitlines() == [
        link, "sysctl -q -p /etc/sysctl.d/90-hyptcn-lab.conf", "sysctl -n net.core.somaxconn",
        "sysctl -n net.ipv4.tcp_max_syn_backlog", *(["done"] if code == 0 else [])]


# Debian 12's /etc/nginx/nginx.conf of nginx 1.22.1-9+deb12u10 byte for byte, as both lab guests had it before
# package B19 was deployed: read read-only with guestfish from their shut-down images (2026-11-28T15:27Z). The lab's
# main configuration is this file with two changes (package B19, Q92 and Q93).
DEBIAN_NGINX = LAB / "tests" / "debian12-nginx.conf"
DEBIAN_NGINX_SHA256 = "48c6a4ec1e1fd28ccf968490f07e34a1d7f755793b2108a3ed8670b1ee2a0aa2"
NGINX_INSTALL = "install -m 644 hyptcn-lab-nginx-main.conf /etc/nginx/nginx.conf"
UNITS_CHECK = "for unit in auth catalog orders docs worker; do"
WORKERS_CHECK = "workers_hold() {"
UNITS = ("auth", "catalog", "orders", "docs", "worker")


def test_nginx_holds_the_connections_of_its_queue_of_package_b19(monkeypatch):
    """Package B19 (Q92, Q93): lab/hyptcn-lab-nginx-main.conf is Debian's nginx.conf of the guests after a leading
    comment, with two changes. A worker of nginx may accept every connection its queue holds, and a proxied request
    holds two, the client's and the upstream's: worker_connections is twice LISTEN_BACKLOG. A worker needs a file
    descriptor for each connection and each file it serves, two a request at most, and a few for its logs and sockets:
    worker_rlimit_nofile is the next power of two, in the main context. Nothing else differs, and the guest identity
    hashes the installed copy (scripts/collection.py LAB_INSTALLED)."""
    from scripts import collection
    s = load_services(monkeypatch)
    debian = DEBIAN_NGINX.read_bytes()
    assert hashlib.sha256(debian).hexdigest() == DEBIAN_NGINX_SHA256
    assert debian.decode().count("\tworker_connections 768;\n") == 1  # The 768 of the guests' alerts.
    lines = (LAB / "hyptcn-lab-nginx-main.conf").read_text().splitlines(keepends=True)
    head = next(i for i, line in enumerate(lines) if not line.startswith("#"))
    include = "include /etc/nginx/modules-enabled/*.conf;\n"
    assert head > 0 and "".join(lines[head:]) == debian.decode().replace(
        include, f"{include}worker_rlimit_nofile {4 * s.LISTEN_BACKLOG};\n").replace(
        "\tworker_connections 768;\n", f"\tworker_connections {2 * s.LISTEN_BACKLOG};\n")
    assert collection.LAB_INSTALLED["/etc/nginx/nginx.conf"] == "lab/hyptcn-lab-nginx-main.conf"
    script = (LAB / "install.sh").read_text().splitlines()
    check = next(line for line in script if line.startswith('if [ "$connections"'))
    assert check == (f'if [ "$connections" != "{2 * s.LISTEN_BACKLOG};" ] || [ "$nofile" != '
                     f'"{4 * s.LISTEN_BACKLOG};" ]; then')


@pytest.mark.parametrize("connections, nofile, fails, code", [
    ("32768;", "65536;", "", 0), ("768;", "65536;", "", 1), ("32768;", "", "", 1), ("", "", "1", 1),
], ids=["applied", "worker_connections_not_applied", "rlimit_not_applied", "nginx_cannot_read_it"])
def test_the_deployment_installs_the_main_configuration_of_nginx_before_its_reload_and_ends_unless_nginx_shows_it(
        tmp_path, monkeypatch, connections, nofile, fails, code):
    """lab/install.sh (package B19, Q92 and Q93): after the lab's nginx.conf is installed and before nginx -t and the
    reload, the lab's main configuration is installed as /etc/nginx/nginx.conf, and nginx -T must show both values. A
    configuration nginx cannot read ends the deployment with nginx's own error. The block runs here in bash with
    install and nginx as shell functions that only record (the configuration nginx -T prints is the case's) and the
    real awk, so nothing on this host is touched."""
    s = load_services(monkeypatch)
    script = (LAB / "install.sh").read_text().splitlines()
    first = script.index(NGINX_INSTALL)
    last = next(i for i in range(first, len(script)) if script[i] == "fi")
    assert script.index("install -m 644 nginx.conf /etc/nginx/conf.d/hyptcn-lab.conf") < first
    assert last < script.index("nginx -t") < script.index("systemctl reload nginx")
    # The block runs no command but the faked ones, awk and shell builtins (a new command there must be faked first).
    assert {line.split()[0] for line in script[first:last + 1]} == {
        "install", "configuration=$(nginx", "connections=$(awk", "nofile=$(awk", "if", "echo", '"65536', "exit", "fi"}
    fakes = ('install() { echo "install $*" >> "$CALLS"; }\n'
             'nginx() { echo "nginx $*" >> "$CALLS"; if [ -n "$FAILS" ]; then '
             'echo "nginx: [emerg] unexpected end of file in /etc/nginx/nginx.conf:9" >&2; return 1; fi; '
             "printf '# configuration file /etc/nginx/nginx.conf:\\n# worker_rlimit_nofile in a comment\\n'; "
             'if [ -n "$NOFILE" ]; then printf "worker_rlimit_nofile %s\\n" "$NOFILE"; fi; '
             "printf 'events {\\n\\tworker_connections %s\\n}\\n' \"$CONNECTIONS\"; }\n")
    calls = tmp_path / "calls"
    block = "set -euo pipefail\n" + fakes + "\n".join(script[first:last + 1]) + "\necho done >> \"$CALLS\"\n"
    reply = subprocess.run(["bash", "-c", block], capture_output=True, text=True, timeout=30,
                           env={"PATH": "/usr/bin:/bin", "CALLS": str(calls), "CONNECTIONS": connections,
                                "NOFILE": nofile, "FAILS": fails, "TMPDIR": str(tmp_path)})
    if fails:
        error = "nginx: [emerg] unexpected end of file in /etc/nginx/nginx.conf:9\n"
    elif code:
        error = (f"nginx is configured with worker_connections {connections} and worker_rlimit_nofile {nofile}, not "
                 f"{2 * s.LISTEN_BACKLOG} and {4 * s.LISTEN_BACKLOG} (lab/install.sh, "
                 "lab/hyptcn-lab-nginx-main.conf)\n")
    else:
        error = ""
    assert (reply.returncode, reply.stderr) == (code, error)
    assert calls.read_text().splitlines() == [NGINX_INSTALL, "nginx -T", *(["done"] if code == 0 else [])]


def test_every_lab_unit_holds_the_threads_and_descriptors_of_its_queue_of_package_b19(monkeypatch):
    """Package B19 (Q93), the rule of package B15: a service holds a thread and at most three file descriptors (its
    connection, one call of another service and one file) for each request its queue holds, so lab/hyptcn-lab@.service
    raises systemd's defaults in the guests (1024 descriptors, TasksMax 2348) to the next power of two."""
    s = load_services(monkeypatch)
    service = (LAB / "hyptcn-lab@.service").read_text().split("[Service]", 1)[1].split("[Install]", 1)[0]
    settings = dict(re.findall(r"^(LimitNOFILE|TasksMax)=(\S+)$", service, re.M))
    assert settings == {"LimitNOFILE": str(4 * s.LISTEN_BACKLOG), "TasksMax": str(2 * s.LISTEN_BACKLOG)}
    assert 2 ** (3 * s.LISTEN_BACKLOG - 1).bit_length() == 4 * s.LISTEN_BACKLOG


@pytest.mark.parametrize("files, tasks, code", [
    ("65536", "32768", 0), ("1024", "32768", 1), ("65536", "2348", 1),
], ids=["applied", "descriptors_not_applied", "tasks_not_applied"])
def test_the_deployment_ends_unless_the_running_lab_units_hold_the_limits_of_their_unit(
        tmp_path, monkeypatch, files, tasks, code):
    """lab/install.sh (package B19, Q93): once the restarted units answer the health wait (systemd sets a unit's limits
    in its process before it runs), each unit's main process must run with the unit's LimitNOFILE and the unit with its
    TasksMax; the worker is the case's. The block runs here in bash with systemctl as a shell function that only records
    and /proc as a directory of this test. Every unit's hard limit of open files is 65536, so in the case of the
    descriptors not applied the worker's soft limit 1024 lies below it, and only a check of the soft limit, the one the
    process meets, ends the deployment (Q94, should_fix 3 of the eighth verification of G0)."""
    s = load_services(monkeypatch)
    script = (LAB / "install.sh").read_text().splitlines()
    first = script.index(UNITS_CHECK)
    last = next(i for i in range(first, len(script)) if script[i] == "done")
    restart = "systemctl restart " + " ".join(f"hyptcn-lab@{unit}" for unit in UNITS)
    assert script.index(restart) < script.index("for _ in $(seq 1 30); do") < first
    assert script[last + 1:] == ["echo 'Lab services ready'"]
    assert {line.split()[0] for line in script[first:last + 1]} == {
        "for", "pid=$(systemctl", "files=$(awk", "tasks=$(systemctl", "if", "echo", '"(lab/hyptcn-lab@.service)"',
        "exit", "fi", "done"}
    proc = tmp_path / "proc"
    for pid, unit in enumerate(UNITS, 100):
        soft = files if unit == "worker" else "65536"
        (proc / str(pid)).mkdir(parents=True)
        (proc / str(pid) / "limits").write_text(
            "Limit                     Soft Limit           Hard Limit           Units     \n"
            "Max processes             7829                 7829                 processes \n"
            f"Max open files            {soft:<20} {'65536':<20} files     \n")
    fakes = ('systemctl() { echo "systemctl $*" >> "$CALLS"; case "$*" in '
             + " ".join(f"*MainPID*{unit}) echo {pid};;" for pid, unit in enumerate(UNITS, 100))
             + ' *TasksMax*worker) echo "$TASKS";; *TasksMax*) echo 32768;; esac; }\n')
    calls = tmp_path / "calls"
    block = ("set -euo pipefail\n" + fakes + "\n".join(script[first:last + 1]).replace("/proc/", f"{proc}/")
             + "\necho done >> \"$CALLS\"\n")
    reply = subprocess.run(["bash", "-c", block], capture_output=True, text=True, timeout=30,
                           env={"PATH": "/usr/bin:/bin", "CALLS": str(calls), "TASKS": tasks})
    error = "" if code == 0 else (f"hyptcn-lab@worker runs with {files} open files and TasksMax {tasks}, not "
                                  f"{4 * s.LISTEN_BACKLOG} and {2 * s.LISTEN_BACKLOG} (lab/hyptcn-lab@.service)\n")
    assert (reply.returncode, reply.stderr) == (code, error)
    shown = [f"systemctl show -p {name} --value hyptcn-lab@{unit}"
             for unit in UNITS for name in ("MainPID", "TasksMax")]
    assert calls.read_text().splitlines() == [*shown, *(["done"] if code == 0 else [])]


MASTER = "nginx: master process /usr/sbin/nginx -g daemon on; master_process on;"


@pytest.mark.parametrize("processes, code", [
    ([("397", MASTER, "1024"), ("398", "nginx: worker process is shutting down", "1024"),
      ("401", "nginx: worker process", "65536"), ("402", "nginx: worker process", "65536")], 0),
    ([("397", MASTER, "1024"), ("398", "nginx: worker process", "1024"), ("401", "nginx: worker process", "65536")], 1),
    ([("397", MASTER, "1024")], 1),
], ids=["new_workers", "a_worker_of_the_old_configuration", "no_worker"])
def test_the_deployment_ends_unless_the_workers_of_the_reload_hold_the_descriptors_of_the_main_configuration(
        tmp_path, processes, code):
    """lab/install.sh (package B19, Q93): after nginx's reload every process titled "nginx: worker process" (not one
    that is shutting down, nor the master) must hold worker_rlimit_nofile of lab/hyptcn-lab-nginx-main.conf in its
    /proc/<pid>/limits. The check tries 20 times 0.5 s apart, then ends the deployment. The block runs here in bash
    with ps and sleep as shell functions that only record and /proc as a directory of this test."""
    script = (LAB / "install.sh").read_text().splitlines()
    first = script.index(WORKERS_CHECK)
    last = next(i for i in range(first, len(script)) if script[i] == "fi")
    assert script.index("systemctl reload nginx") < first and last < script.index("for _ in $(seq 1 30); do")
    assert {line.split()[0] for line in script[first:last + 1]} == {
        "workers_hold()", "local", "while", "[", "found=$((found", "done", "}", "held=", "for", "if", "sleep", "echo",
        "exit", "fi"}
    proc = tmp_path / "proc"
    for pid, _, soft in processes:
        (proc / pid).mkdir(parents=True)
        (proc / pid / "limits").write_text(f"Max open files            {soft:<20} 524288               files     \n")
    listing = "".join(f"{pid:>7} {title}{' ' * 20}\n" for pid, title, _ in processes)  # ps pads, as nginx's titles.
    fakes = ('ps() { echo "ps $*" >> "$CALLS"; printf "%s" "$LISTING"; }\n'
             'sleep() { echo "sleep $*" >> "$CALLS"; }\n')
    calls = tmp_path / "calls"
    block = ("set -euo pipefail\n" + fakes + "\n".join(script[first:last + 1]).replace("/proc/", f"{proc}/")
             + "\necho done >> \"$CALLS\"\n")
    reply = subprocess.run(["bash", "-c", block], capture_output=True, text=True, timeout=30,
                           env={"PATH": "/usr/bin:/bin", "CALLS": str(calls), "LISTING": listing})
    error = "" if code == 0 else ("nginx's workers do not run with 65536 open files after the reload "
                                  "(lab/hyptcn-lab-nginx-main.conf)\n")
    assert (reply.returncode, reply.stderr) == (code, error)
    ps = "ps -C nginx -o pid=,args="
    assert calls.read_text().splitlines() == ([ps, "done"] if code == 0 else [ps, "sleep 0.5"] * 20)


def test_a_call_of_another_service_and_nginx_wait_as_long_as_the_client_of_package_b19(monkeypatch):
    """Package B19 (Q93): fetch(), a service's call of another (the token at auth, the prices or the product at
    catalog), waits as long as the generator's client; its 4 s ended a request whose callee waited for its pool. nginx
    connects to a service as long (2 s before) and reads from one as long, as before."""
    from scripts import host_traffic
    s = load_services(monkeypatch)
    seen = []

    def urlopen(request, timeout):
        seen.append((request.full_url, timeout))
        return io.BytesIO(b'{"user": "u1"}')
    monkeypatch.setattr(s.urllib.request, "urlopen", urlopen)
    assert s.fetch("auth", "/api/auth/check", token="t", rid="r-1") == {"user": "u1"}
    assert seen == [("http://127.0.0.1:8082/api/auth/check", host_traffic.TIMEOUT_S)]
    assert s.FETCH_TIMEOUT_S == host_traffic.TIMEOUT_S == WAIT_S
    timeouts = re.findall(r"^\s*proxy_(connect|read)_timeout\s+(\d+)s;", (LAB / "nginx.conf").read_text(), re.M)
    assert timeouts == [("connect", str(host_traffic.TIMEOUT_S)), ("read", str(host_traffic.TIMEOUT_S))]


def test_journald_keeps_every_request_line_of_the_lab_units_of_package_b17():
    """Package B17 (Q85): the lab's units raise journald's rate limit far above their lines, one per handled request
    (log_request). journald's default of 10000 lines per 30 s dropped 8348 lines of the catalog at the arrival peak of
    long run 27 of G2 (eshop_high), and the log audit refuses a session whose journal lost lines."""
    service = (LAB / "hyptcn-lab@.service").read_text().split("[Service]", 1)[1].split("[Install]", 1)[0]
    settings = dict(re.findall(r"^(LogRateLimit\w+)=(\S+)$", service, re.M))
    assert settings == {"LogRateLimitIntervalSec": "30s", "LogRateLimitBurst": "1000000"}
    assert int(settings["LogRateLimitBurst"]) / 30 > 10 * 650  # The catalog at the eshop saturation boundary: ~650/s.


class Holding:
    """The next n product statements of `connections` wait inside their transactions, each holding its connection,
    until release() lets one go on; release_all() lets every one go on, also the later ones."""

    def __init__(self, connections, n):
        self.gate, self.inside, self.lock, self.n, self.open = threading.Semaphore(0), [], threading.Lock(), n, False
        connections.block = self.block

    def block(self, sql):
        if PRODUCT_SQL in sql:
            with self.lock:
                if self.open or len(self.inside) == self.n:
                    return
                self.inside.append(sql)
            self.gate.acquire()

    def release(self):
        self.gate.release()

    def release_all(self):
        with self.lock:
            self.open = True
        for _ in range(self.n):
            self.gate.release()


def until(condition, timeout=10.):
    """Wait (polling) until condition() holds; False when it did not within `timeout` seconds."""
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(.01)
    return True


def request(s, results, label):
    """A product detail of the catalog in a thread of its own; (label, status, body, start, end) goes to results."""
    def run():
        started = time.monotonic()
        status, body, _ = call(s, "catalog", "GET", "/api/catalog/1")
        results.append((label, status, body, started, time.monotonic()))
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def test_the_thirteenth_concurrent_request_waits_and_succeeds_once_a_connection_is_returned(monkeypatch):
    """12 requests hold the 12 connections of the catalog's pool; the 13th waits, holding none, and gets the
    connection the first released one returns (before B13 it got 503 at once: PoolError of a full pool)."""
    results = []

    def scenario(s, connections):
        held = Holding(connections, 12)
        try:
            threads = [request(s, results, n) for n in range(12)]
            assert until(lambda: len(held.inside) == 12) and len(connections.out) == 12
            late = request(s, results, "13th")
            time.sleep(.5)
            assert results == [] and len(connections.out) == 12  # It waits and holds no connection while it waits.
            held.release()
            late.join(WAIT_S)
            assert not late.is_alive()
        finally:
            held.release_all()
        for thread in threads:
            thread.join(10)
    s, connections = served(monkeypatch, "catalog", scenario)
    assert (connections.minconn, connections.maxconn) == (12, 12)
    label, status, body, started, ended = next(r for r in results if r[0] == "13th")
    assert status == 200 and body["id"] == 1 and ended - started >= .5
    assert len(results) == 13 and sorted(r[1] for r in results) == [200] * 13
    assert connections.out == set() and connections.taken == 13
    # Every transaction first limits its statements to the same 3 s, not to the pool's wait.
    assert connections.statements.count(f"SET LOCAL statement_timeout = '{STATEMENT_S}s'") == 13


def test_the_pool_waits_as_long_as_the_client_and_a_statement_runs_3_s_of_package_b19(monkeypatch):
    """Package B19 (the lead's answer to Q91): the pool waits as long as the generator's client waits for a reply, so
    nothing on a request's path refuses it before the client; the statement_timeout stays the 3 s of Q74, by which the
    lock of the event zamok_tabulky ends an order write with a 503 (lab/udalosti.py _orders_locked)."""
    from scripts import host_traffic
    s = load_services(monkeypatch)
    assert (s.POOL_WAIT_S, s.DATABASE_TIMEOUT_S) == (host_traffic.TIMEOUT_S, STATEMENT_S) == (WAIT_S, 3)
    assert s.STATEMENT_TIMEOUT == "SET LOCAL statement_timeout = '3s'"


def test_a_request_that_would_wait_longer_than_the_client_gets_503(monkeypatch, capsys):
    """All 12 connections stay taken: the 13th request waits the pool's 10 s, then gets 503 from the PoolError as
    before, its journal line "dependency error: connection pool exhausted"; the 12 then finish and return theirs."""
    results = []

    def scenario(s, connections):
        held = Holding(connections, 12)
        try:
            threads = [request(s, results, n) for n in range(12)]
            assert until(lambda: len(held.inside) == 12)
            request(s, results, "13th").join(WAIT_S + 5)
        finally:
            held.release_all()
        for thread in threads:
            thread.join(10)
    s, connections = served(monkeypatch, "catalog", scenario)
    label, status, body, started, ended = next(r for r in results if r[0] == "13th")
    assert (status, body) == (503, {"error": "dependency unavailable"})
    assert WAIT_S <= ended - started < WAIT_S + 2
    assert "dependency error: connection pool exhausted" in capsys.readouterr().err
    assert sorted(r[1] for r in results if r[0] != "13th") == [200] * 12
    assert connections.out == set() and connections.taken == 12


def test_no_wait_is_for_a_connection_of_its_own_thread(monkeypatch):
    """No deadlock: a thread that holds a connection never waits for another, it takes a free one at once or fails at
    once as before. On the worker's pool of one a second take would wait for the thread's own connection; on a
    service's pool requests that each took a second one at a time could wait for each other's."""
    found, results = {}, []

    def worker(s, connections):
        error = sys.modules["psycopg2.pool"].PoolError
        with s.database():
            started = time.monotonic()
            with pytest.raises(error, match="^connection pool exhausted$"):
                with s.database():
                    pass
            found["worker"] = time.monotonic() - started
        found["worker_after"] = len(connections.out)
        with s.database():  # The connection went back: the next round takes it at once.
            found["worker_again"] = len(connections.out)

    def catalog(s, connections):
        held = Holding(connections, 11)
        try:
            threads = [request(s, results, n) for n in range(11)]
            assert until(lambda: len(held.inside) == 11)
            with s.database():  # The 12th connection; a second one of this thread fails at once.
                started = time.monotonic()
                with pytest.raises(sys.modules["psycopg2.pool"].PoolError):
                    with s.database():
                        pass
                found["catalog"] = time.monotonic() - started
        finally:
            held.release_all()
        for thread in threads:
            thread.join(10)
        with s.database():  # With connections free a second one of this thread is lent at once.
            with s.database():
                found["two"] = len(connections.out)
    _, connections = served(monkeypatch, "worker", worker)
    assert (connections.minconn, connections.maxconn) == (1, 1)
    assert found["worker"] < 1 and found["worker_after"] == 0 and found["worker_again"] == 1
    served(monkeypatch, "catalog", catalog)
    assert found["catalog"] < 1 and found["two"] == 2 and sorted(r[1] for r in results) == [200] * 11


def test_every_connection_taken_goes_back_also_on_an_error(monkeypatch):
    """A statement that fails is answered 503 and its connection goes back; a connection that cannot be opened takes
    nothing: after 13 of each the 12 connections still serve 12 requests at a time."""
    results = []

    def scenario(s, connections):
        psycopg2 = sys.modules["psycopg2"]  # The guest's, or the stub load_services puts in its place.

        def fail(sql):
            if PRODUCT_SQL in sql:
                raise psycopg2.Error("server closed the connection unexpectedly")
        connections.block = fail
        assert [call(s, "catalog", "GET", "/api/catalog/1")[0] for _ in range(13)] == [503] * 13
        opened = connections.getconn

        def refuse():
            raise psycopg2.OperationalError("could not connect to server")
        connections.getconn, connections.block = refuse, None
        assert [call(s, "catalog", "GET", "/api/catalog/1")[0] for _ in range(13)] == [503] * 13
        connections.getconn = opened
        held = Holding(connections, 12)
        try:
            threads = [request(s, results, n) for n in range(12)]
            assert until(lambda: len(held.inside) == 12) and len(connections.out) == 12
        finally:
            held.release_all()
        for thread in threads:
            thread.join(10)
    _, connections = served(monkeypatch, "catalog", scenario)
    assert connections.out == set() and sorted(r[1] for r in results) == [200] * 12
