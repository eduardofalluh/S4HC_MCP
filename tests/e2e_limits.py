"""One time limit for a whole MCP exchange in the end-to-end tests. Without it, a test server that stops
answering holds each call for the client's read timeout (minutes) and the CI job until the runner kills it
(an hour, seen 2026-12-07): with it, the test fails within a minute and shows the server's log."""

from __future__ import annotations

import asyncio

import pytest

CALL_TIMEOUT = 60


def run(coro, log_path: str | None = None):
    try:
        return asyncio.run(asyncio.wait_for(coro, CALL_TIMEOUT))
    except TimeoutError:
        tail = ""
        if log_path:
            try:
                with open(log_path) as f:
                    tail = "".join(f.readlines()[-40:])
            except OSError:
                pass
        pytest.fail(f"The MCP server didn't answer within {CALL_TIMEOUT}s. Its log ends with:\n{tail}")
