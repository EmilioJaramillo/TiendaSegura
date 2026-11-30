import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import app as tienda  # noqa: E402


@pytest.fixture()
def client():
    os.makedirs(os.path.dirname(tienda.DB_PATH), exist_ok=True)
    tienda.init_db()
    tienda.app.config["TESTING"] = True
    tienda.app.config["PROPAGATE_EXCEPTIONS"] = False
    with tienda.app.test_client() as c:
        yield c
