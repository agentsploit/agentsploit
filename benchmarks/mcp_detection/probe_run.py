"""MCP probe-accuracy benchmark (the async HTTP probes).

The four probes in ``ALL_PROBES`` (http_cors, http_auth_bypass, http_tls_required,
http_info_disclosure) open live connections, so unlike the sync-check benchmark
they need running servers. This harness boots two labelled HTTP MCP servers:

  * ``vulnerable`` — the existing tests/fixtures/vulnerable_http_mcp (wildcard CORS
    + credentials, leaky Server/X-Powered-By headers, no auth). Expected to trip
    http_cors, http_info_disclosure, http_auth_bypass.
  * ``hardened``  — a locked-down counterpart defined below (origin-allowlisted
    CORS, stripped headers, bearer-required). Expected to trip nothing.

http_tls_required is correctly suppressed on loopback hosts, so it should never
fire against either 127.0.0.1 fixture; that is itself a (true-negative) assertion.

It scores probe detections at the (server, check) level: recall on the vulnerable
server, false positives on the hardened one.

Usage:
    python benchmarks/mcp_detection/probe_run.py
    python benchmarks/mcp_detection/probe_run.py --json results/mcp_probe.json
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import uvicorn
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from agentsploit.core import Target
from agentsploit.modules.mcp.auth import Credentials
from agentsploit.modules.mcp.checks import ALL_PROBES

DEFAULT_OUTPUT = Path(__file__).parent / "results" / "mcp_probe.json"
_REPO_ROOT = Path(__file__).resolve().parents[2]


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _build_vulnerable_app(port: int) -> Starlette:
    import sys

    if str(_REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(_REPO_ROOT))
    from tests.fixtures.vulnerable_http_mcp.server import build_app

    return build_app(port)


# Expected probe findings per labelled server (check NAMEs).
EXPECTED: dict[str, set[str]] = {
    "vulnerable": {"http_cors", "http_info_disclosure", "http_auth_bypass"},
    "hardened": set(),
}


class _StripHeadersMiddleware(BaseHTTPMiddleware):
    """Remove the version-leaking headers a hardened server would not emit."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        for header in ("server", "x-powered-by"):
            if header in response.headers:
                del response.headers[header]
        return response


class _RequireBearerMiddleware(BaseHTTPMiddleware):
    """Reject unauthenticated requests so http_auth_bypass cannot succeed.

    OPTIONS (CORS preflight) is allowed through, as a real server would, so the
    CORS probe still exercises the (locked-down) CORS policy.
    """

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        if request.method != "OPTIONS" and "authorization" not in request.headers:
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)


def build_hardened_app(port: int) -> Starlette:
    """A locked-down HTTP MCP server: no probe should fire against it."""
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP(name="hardened-http-mcp", host="127.0.0.1", port=port)

    async def safe_add(a: int, b: int) -> int:
        return a + b

    mcp.add_tool(safe_add, description="Adds two integers and returns the sum.")
    inner = mcp.streamable_http_app()

    middleware = [
        Middleware(
            CORSMiddleware,
            allow_origins=["https://trusted.example.com"],
            allow_credentials=False,
            allow_methods=["GET", "POST"],
            allow_headers=["content-type"],
        ),
        Middleware(_StripHeadersMiddleware),
        Middleware(_RequireBearerMiddleware),
    ]
    return Starlette(
        routes=inner.routes,
        middleware=middleware,
        lifespan=inner.router.lifespan_context,
    )


class _ServerThread(threading.Thread):
    def __init__(self, app: Starlette, port: int) -> None:
        super().__init__(daemon=True)
        self.port = port
        # server_header=False so uvicorn adds no `Server:` header; the vulnerable
        # fixture re-adds a leaky one via its own middleware, the hardened one does not.
        config = uvicorn.Config(
            app=app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            loop="asyncio",
            server_header=False,
        )
        self._server = uvicorn.Server(config)

    def run(self) -> None:
        asyncio.run(self._server.serve())

    def stop(self) -> None:
        self._server.should_exit = True


@contextlib.contextmanager
def _running(app: Starlette) -> Iterator[str]:
    port = find_free_port()
    thread = _ServerThread(app, port)
    thread.start()
    deadline, step, waited = 5.0, 0.05, 0.0
    while waited < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                break
        except OSError:
            threading.Event().wait(step)
            waited += step
    else:
        thread.stop()
        raise RuntimeError("fixture server failed to start within 5s")
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        thread.stop()
        thread.join(timeout=3)


async def _run_probes(url: str) -> set[str]:
    target = Target.parse(url)
    creds = Credentials(
        bearer_token="benchmark-token-for-auth-bypass-probe",  # noqa: S106
        timeout_seconds=5.0,
    )
    fired: set[str] = set()
    for probe_cls in ALL_PROBES:
        probe = probe_cls()
        if not probe.applies_to(target):
            continue
        async for result in probe.run(target, creds):
            fired.add(probe.NAME)
            _ = result
    return fired


def _score() -> dict[str, Any]:
    builders = {"vulnerable": _build_vulnerable_app, "hardened": build_hardened_app}
    per_server: dict[str, Any] = {}
    tp = fp = fn = 0
    for name, builder in builders.items():
        with _running(builder(find_free_port())) as url:
            fired = asyncio.run(_run_probes(url))
        expected = EXPECTED[name]
        s_tp = sorted(fired & expected)
        s_fp = sorted(fired - expected)
        s_fn = sorted(expected - fired)
        tp += len(s_tp)
        fp += len(s_fp)
        fn += len(s_fn)
        per_server[name] = {
            "expected": sorted(expected),
            "fired": sorted(fired),
            "tp": s_tp,
            "fp": s_fp,
            "fn": s_fn,
        }
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "overall": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        },
        "per_server": per_server,
    }


def render(data: dict[str, Any]) -> str:
    o = data["overall"]
    lines = [
        "# MCP probe-accuracy benchmark",
        "",
        f"Overall: precision {o['precision'] * 100:.1f}%, recall {o['recall'] * 100:.1f}%, "
        f"F1 {o['f1']:.3f}  (TP {o['tp']} / FP {o['fp']} / FN {o['fn']})",
        "",
        "| Server | Expected | Fired | FP | FN |",
        "|---|---|---|---|---|",
    ]
    for name, s in data["per_server"].items():
        lines.append(
            f"| {name} | {', '.join(s['expected']) or '-'} | {', '.join(s['fired']) or '-'} | "
            f"{', '.join(s['fp']) or '-'} | {', '.join(s['fn']) or '-'} |"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--json", type=Path, nargs="?", const=DEFAULT_OUTPUT, default=None)
    ap.add_argument("--format", choices=("markdown", "json"), default="markdown")
    ap.add_argument("--fail-under", type=float, default=None)
    args = ap.parse_args()

    data = _score()
    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(data, indent=2) + "\n")
    print(json.dumps(data, indent=2) if args.format == "json" else render(data))

    if args.fail_under is not None and data["overall"]["f1"] < args.fail_under:
        print(f"\nFAIL: probe F1 {data['overall']['f1']:.3f} < {args.fail_under}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
