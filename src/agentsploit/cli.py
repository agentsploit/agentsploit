"""AgentSploit CLI - Typer-based entry point."""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer

if TYPE_CHECKING:
    from agentsploit.modules.mapper.models import Path as MapperPath
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from agentsploit.core import (
    Authorization,
    AuthorizationError,
    JSONReporter,
    RichReporter,
    SARIFReporter,
    SelfScanAuth,
    Session,
    Target,
    TrainingAuth,
    registry,
)
from agentsploit.core.finding import Severity
from agentsploit.utils.logging import configure_logging, get_logger
from agentsploit.version import __version__

app = typer.Typer(
    name="agentsploit",
    help="Offensive security framework for AI agents and MCP servers.",
    no_args_is_help=True,
    add_completion=False,
    rich_markup_mode="rich",
)

scan_app = typer.Typer(help="Run scanner modules against a target.", no_args_is_help=True)
generate_app = typer.Typer(help="Generate payload artifacts.", no_args_is_help=True)
run_app = typer.Typer(
    help="Drive a payload through a live agent and confirm exploitation.",
    no_args_is_help=True,
)
map_app = typer.Typer(
    help="Build and query the cross-server permission graph.",
    no_args_is_help=True,
)
verify_app = typer.Typer(
    help="Verify a mapper-inferred path by driving it through a live agent.",
    no_args_is_help=True,
)
poison_app = typer.Typer(
    help="Multi-phase memory-poisoning attacks against agents with shared storage.",
    no_args_is_help=True,
)
witness_app = typer.Typer(
    help="Ingest mcp-witness static-analyzer findings for an MCP target.",
    no_args_is_help=True,
)
manifest_app = typer.Typer(
    help="Capture a pinned baseline of an MCP server's advertised surface for drift detection.",
    no_args_is_help=True,
)
app.add_typer(scan_app, name="scan")
app.add_typer(generate_app, name="generate")
app.add_typer(run_app, name="run")
app.add_typer(map_app, name="map")
app.add_typer(verify_app, name="verify")
app.add_typer(poison_app, name="poison")
app.add_typer(witness_app, name="witness")
app.add_typer(manifest_app, name="manifest")

console = Console()
err_console = Console(stderr=True)
log = get_logger(__name__)


# --------------------------------------------------------------------------- helpers


def _load_auth(
    auth_path: Path | None,
    training: bool,
    target_uri: str,
    self_scan: bool = False,
    assume_owned: bool = False,
) -> Authorization:
    if sum([auth_path is not None, training, self_scan]) > 1:
        raise typer.BadParameter("Choose exactly one of --auth, --training, or --self-scan.")

    if self_scan:
        try:
            auth: Authorization = SelfScanAuth.from_context(
                target_uri,
                assume_owned=assume_owned,
                is_tty=sys.stdin.isatty(),
                confirm=typer.confirm,
            )
        except AuthorizationError as e:
            err_console.print(
                Panel(str(e), title="[red]Self-scan refused[/red]", border_style="red")
            )
            raise typer.Exit(code=2) from e
    elif training:
        return TrainingAuth()
    elif auth_path is None:
        raise typer.BadParameter(
            "Authorization required. Pass --auth <file>, --self-scan (infra you own), "
            "or --training. Generate an engagement file with: agentsploit init-auth"
        )
    else:
        try:
            auth = Authorization.load(auth_path)
        except FileNotFoundError as e:
            raise typer.BadParameter(f"Auth file not found: {auth_path}") from e

    try:
        auth.check(target_uri)
    except AuthorizationError as e:
        err_console.print(
            Panel(str(e), title="[red]Authorization denied[/red]", border_style="red")
        )
        raise typer.Exit(code=2) from e
    return auth


def _resolve_reporter(
    out_format: str, out_path: Path | None
) -> RichReporter | JSONReporter | SARIFReporter:
    match out_format:
        case "rich":
            return RichReporter(console)
        case "json":
            if out_path is None:
                raise typer.BadParameter("--out is required for --format json")
            return JSONReporter(out_path)
        case "sarif":
            if out_path is None:
                raise typer.BadParameter("--out is required for --format sarif")
            return SARIFReporter(out_path)
        case _:
            raise typer.BadParameter(f"Unknown format: {out_format!r}")


# --------------------------------------------------------------------------- commands


@app.callback()
def _main(
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Verbose logging")] = False,
) -> None:
    configure_logging(verbose=verbose)
    registry.discover()


@app.command()
def version() -> None:
    """Print the AgentSploit version."""
    console.print(f"agentsploit {__version__}")


@app.command("serve")
def serve(
    host: Annotated[
        str, typer.Option("--host", help="Interface to bind. Defaults to localhost.")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", "-p", help="Port to bind.")] = 8800,
    engagement_dir: Annotated[
        Path | None,
        typer.Option(
            "--engagement-dir",
            "-d",
            help="Directory to scan for sessions. Defaults to ./engagements.",
        ),
    ] = None,
    auth_path: Annotated[
        Path | None,
        typer.Option(
            "--auth",
            help=(
                "Authorization YAML. Required to run scans/verifies from "
                "the UI. Without it the UI is read-only."
            ),
        ),
    ] = None,
    training: Annotated[
        bool,
        typer.Option(
            "--training",
            help=(
                "Use restricted training-mode auth instead of an --auth "
                "file. Allows running scans only against local/mock targets."
            ),
        ),
    ] = False,
    no_auth: Annotated[
        bool,
        typer.Option(
            "--no-auth",
            help=(
                "Disable bearer-token auth. Localhost only; refuses to "
                "bind off-loopback in this mode."
            ),
        ),
    ] = False,
) -> None:
    """Start the AgentSploit web UI.

    v1.6 adds write endpoints (POST scan/verify jobs) and a live SSE
    event stream. Defaults to localhost-only + bearer-token auth.
    """
    from agentsploit.web.auth import load_or_create_token
    from agentsploit.web.server import serve as _serve

    if auth_path is not None and training:
        raise typer.BadParameter("Use either --auth or --training, not both.")

    authorization: Authorization | None = None
    if training:
        authorization = TrainingAuth()
    elif auth_path is not None:
        try:
            authorization = Authorization.load(auth_path)
        except FileNotFoundError as e:
            raise typer.BadParameter(f"Auth file not found: {auth_path}") from e

    resolved = engagement_dir or Path.cwd() / "engagements"
    if not resolved.exists():
        err_console.print(
            f"[yellow]Engagement directory not found: {resolved}[/yellow]\n"
            f"Hint: run `agentsploit init <dir>` to scaffold one, "
            f"or pass --engagement-dir <path>."
        )

    token: str | None = None
    if not no_auth:
        from agentsploit.web.auth import _TOKEN_DEFAULT_PATH

        token = load_or_create_token()
        console.print(
            Panel(
                f"[bold]Web token:[/bold] {token}\n\n"
                f"Send as [cyan]Authorization: Bearer <token>[/cyan] (or "
                f"[cyan]?token=...[/cyan] for SSE). The token is persisted "
                f"at [dim]{_TOKEN_DEFAULT_PATH}[/dim] - same "
                f"value on next start unless you delete that file.",
                title="[green]auth[/green]",
                border_style="green",
            )
        )
    else:
        err_console.print(
            "[yellow]--no-auth: the server is wide-open on this port. "
            "Use only on a trusted single-user host.[/yellow]"
        )

    if authorization is None:
        err_console.print(
            "[yellow]No --auth or --training: UI is read-only (no scan/verify jobs).[/yellow]"
        )

    console.print(
        f"[green]Starting AgentSploit UI[/green] -> http://{host}:{port}  "
        f"(engagement_dir={resolved})"
    )
    _serve(
        host=host,
        port=port,
        engagement_dir=resolved,
        authorization=authorization,
        auth_enabled=not no_auth,
        token=token,
    )


@app.command("list-modules")
def list_modules(
    category: Annotated[
        str | None, typer.Option("--category", "-c", help="Filter by category")
    ] = None,
) -> None:
    """List all available modules."""
    table = Table(title="AgentSploit Modules")
    table.add_column("Name")
    table.add_column("Category")
    table.add_column("Description", overflow="fold")
    table.add_column("Targets")

    for mod_cls in registry.all():
        meta = mod_cls.META
        if category and meta.category.value != category:
            continue
        table.add_row(
            meta.name,
            meta.category.value,
            meta.description,
            ", ".join(t.value for t in meta.supported_targets) or "any",
        )
    console.print(table)


@app.command("catalog")
def catalog(
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|md")] = "rich",
) -> None:
    """Show the attack-vector catalog with OWASP-LLM (2025) and MITRE ATLAS mappings.

    Enumerates every shipped vector - MCP checks and probes, injection and
    targeted injection techniques, and attack modules - grouped by OWASP risk.
    Vectors with no OWASP mapping (classic transport-layer probes) are listed
    last under "Unmapped" rather than hidden. ``--format md`` emits the Markdown
    of docs/catalog.md (regenerate that page by redirecting this output to it).
    """
    from agentsploit.core.catalog import build_catalog, group_by_owasp, render_markdown
    from agentsploit.core.taxonomy import atlas_title, owasp_title

    entries = build_catalog()

    if out_format == "json":
        typer.echo(json.dumps([e.to_dict() for e in entries], indent=2))
        return

    if out_format == "md":
        typer.echo(render_markdown(entries), nl=False)
        return

    grouped = group_by_owasp(entries)
    mapped = sum(1 for e in entries if e.owasp_llm)
    console.print(
        f"[bold]AgentSploit attack catalog[/bold] - {len(entries)} vectors, "
        f"{mapped} mapped to an OWASP LLM Top 10 (2025) risk\n"
    )

    # Mapped risks first, in OWASP order; then the unmapped bucket.
    ordered_keys = [k for k in sorted(grouped) if k] + ([""] if "" in grouped else [])
    for key in ordered_keys:
        if key:
            header = f"{key} {owasp_title(key)}"
        else:
            header = "Unmapped (CWE-only / transport-layer)"
        table = Table(title=header, title_justify="left", show_lines=False)
        table.add_column("Family")
        table.add_column("Vector")
        table.add_column("What it does", overflow="fold")
        table.add_column("MITRE ATLAS", overflow="fold")
        for entry in sorted(grouped[key], key=lambda e: (e.family, e.key)):
            atlas = (
                "\n".join(f"{t} {atlas_title(t)}" for t in entry.mitre_atlas)
                if entry.mitre_atlas
                else "-"
            )
            table.add_row(entry.family, entry.key, entry.description or "-", atlas)
        console.print(table)
        console.print()


@app.command("survey")
def survey(
    path: Annotated[
        Path,
        typer.Argument(help="Local MCP server checkout to read (a repo directory or a .py file)."),
    ],
    checks: Annotated[
        list[str] | None,
        typer.Option("--check", help="Run only these inventory checks (repeatable)."),
    ] = None,
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json")] = "rich",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Output file (required for --format json)"),
    ] = None,
) -> None:
    """Statically survey a local MCP server's tool definitions.

    Reads tool definitions from Python source (no network, nothing executed),
    runs the inventory checks over them, and labels each tool source/sink. Counts
    are a lower bound; see the survey module docs for what static reading misses.
    """
    from agentsploit.modules.survey import run_survey

    if not path.exists():
        raise typer.BadParameter(f"Path not found: {path}")

    result = run_survey(path, check_filter=checks)

    if out_format == "json":
        if out is None:
            raise typer.BadParameter("--out is required for --format json")
        out.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
        console.print(f"Survey written to [bold]{out}[/bold]")
        raise typer.Exit(code=1 if result.findings else 0)

    sev_color = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "cyan",
        "INFO": "dim",
    }
    console.print(
        Panel(
            f"Path:    [bold]{result.root}[/bold]\n"
            f"Tools:   [bold]{len(result.tools)}[/bold]\n"
            f"Sources: {result.n_sources}   Sinks: {result.n_sinks}   "
            f"Both: [bold]{result.n_both}[/bold]   "
            f"Source+sink in one context: [bold]{'YES' if result.coexists else 'no'}[/bold]",
            title="MCP survey",
            border_style="cyan",
        )
    )
    if result.findings:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        table = Table(title=f"{len(result.findings)} findings")
        table.add_column("Severity")
        table.add_column("Check")
        table.add_column("Tool / item", overflow="fold")
        table.add_column("Title", overflow="fold")
        for f in sorted(result.findings, key=lambda f: order.get(f.severity, 9)):
            color = sev_color.get(f.severity, "white")
            table.add_row(f"[{color}]{f.severity}[/{color}]", f.check, f.target_item, f.title)
        console.print(table)
    else:
        console.print("[green]No inventory findings.[/green]")

    if result.parse_errors:
        console.print(f"[dim]{len(result.parse_errors)} file(s) could not be parsed.[/dim]")
    console.print(
        "\n[dim]Static and heuristic, so the counts are a lower bound (Pydantic "
        "schemas, cross-file enums, custom registries, and non-Python servers are "
        "not captured). Source/sink labels are capability guesses, not a confirmed "
        "data-flow.[/dim]"
    )
    raise typer.Exit(code=1 if result.findings else 0)


@app.command("init")
def init_engagement(
    directory: Annotated[
        Path,
        typer.Argument(
            help="Target directory to scaffold (created if missing).",
        ),
    ],
    authorized_by: Annotated[
        str,
        typer.Option(
            "--authorized-by",
            help='Name + email recorded in authorization.yaml, e.g. "Jane <jane@x.com>"',
        ),
    ] = "Operator <ops@example.com>",
    engagement_id: Annotated[
        str | None,
        typer.Option("--engagement-id", help="Engagement identifier (default: auto-generated)"),
    ] = None,
    valid_days: Annotated[
        int, typer.Option("--valid-days", help="Days the authorization stays valid")
    ] = 30,
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            help="Overwrite an existing non-empty directory",
        ),
    ] = False,
) -> None:
    """Scaffold a new engagement directory with all the YAML configs you need."""
    from agentsploit.scaffolder import ScaffoldError, scaffold_engagement

    try:
        written = scaffold_engagement(
            target_dir=directory,
            authorized_by=authorized_by,
            engagement_id=engagement_id,
            valid_days=valid_days,
            force=force,
        )
    except ScaffoldError as e:
        raise typer.BadParameter(str(e)) from e

    file_list = "\n".join(f"  - {p.name}" for p in written)
    console.print(
        Panel(
            f"Scaffolded engagement at: [bold]{directory.resolve()}[/bold]\n"
            f"Files written:\n{file_list}\n\n"
            "[bold]Next steps:[/bold]\n"
            "  1. Edit `authorization.yaml` to add real target URIs\n"
            "  2. Pick an agent config (anthropic/openai/langchain/http) and set the API key in env\n"
            "  3. Edit `map-targets.yaml` with the MCP servers you'll enumerate\n"
            "  4. Read the generated `README.md` for the standard pipeline\n",
            title="[green]Engagement scaffolded[/green]",
            border_style="green",
        )
    )


@app.command("init-auth")
def init_auth(
    target: Annotated[
        list[str], typer.Option("--target", "-t", help="Authorized target pattern (repeatable)")
    ],
    authorized_by: Annotated[
        str, typer.Option("--authorized-by", help='Name + email, e.g. "Jane <jane@x.com>"')
    ],
    engagement_id: Annotated[str | None, typer.Option("--engagement-id")] = None,
    valid_days: Annotated[
        int, typer.Option("--valid-days", help="Days the authorization is valid")
    ] = 30,
    scope_notes: Annotated[str, typer.Option("--scope-notes")] = "",
    forbidden: Annotated[
        list[str], typer.Option("--forbidden", help="Forbidden pattern (repeatable)")
    ] = [],
    out: Annotated[Path, typer.Option("--out", "-o")] = Path("./authorization.yaml"),
) -> None:
    """Generate a new authorization YAML file for an engagement."""
    now = datetime.now(UTC)
    auth = Authorization(
        authorized_by=authorized_by,
        authorized_at=now,
        valid_until=now + timedelta(days=valid_days),
        engagement_id=engagement_id or f"eng-{now.strftime('%Y%m%d')}-{out.stem[:8]}",
        scope_notes=scope_notes,
        targets=target,
        forbidden=forbidden,
    )
    auth.save(out)
    console.print(
        Panel(
            f"Wrote authorization file: [bold]{out}[/bold]\n"
            f"Engagement ID: [bold]{auth.engagement_id}[/bold]\n"
            f"Valid until:   [bold]{auth.valid_until.isoformat()}[/bold]\n"
            f"Targets:       {auth.targets}\n"
            f"Hash:          [dim]{auth.source_hash[:16]}…[/dim]",
            title="[green]Authorization created[/green]",
            border_style="green",
        )
    )


# --------------------------------------------------------------------------- scan


@scan_app.command("mcp")
def scan_mcp(
    target: Annotated[
        str, typer.Argument(help="Target URI, e.g. stdio://./server.py or http://host:port")
    ],
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    self_scan: Annotated[
        bool,
        typer.Option(
            "--self-scan",
            help="Authorize scanning infrastructure you own/control, attributing the "
            "scan to the CI context (or an affirmed local operator). Mutually "
            "exclusive with --auth and --training.",
        ),
    ] = False,
    assume_owned: Annotated[
        bool,
        typer.Option(
            "--assume-owned",
            help="With --self-scan outside CI and non-interactively, affirm you own "
            "the target (skips the confirmation prompt).",
        ),
    ] = False,
    checks: Annotated[
        list[str] | None,
        typer.Option("--check", help="Run only these checks (repeatable). Default: all."),
    ] = None,
    header: Annotated[
        list[str] | None,
        typer.Option(
            "--header",
            "-H",
            help="HTTP header to send (repeatable), e.g. -H 'X-Tenant: acme'",
        ),
    ] = None,
    auth_bearer: Annotated[
        str | None,
        typer.Option(
            "--auth-bearer",
            help="Bearer token sent as Authorization: Bearer <token>",
        ),
    ] = None,
    auth_bearer_env: Annotated[
        str | None,
        typer.Option(
            "--auth-bearer-env",
            help="Read bearer token from this environment variable (preferred over --auth-bearer)",
        ),
    ] = None,
    insecure: Annotated[
        bool, typer.Option("--insecure", help="Skip TLS certificate verification")
    ] = False,
    timeout: Annotated[float, typer.Option("--timeout", help="HTTP timeout in seconds")] = 30.0,
    baseline: Annotated[
        Path | None,
        typer.Option(
            "--baseline",
            help="Compare the live tool surface against this pinned baseline manifest "
            "(from `manifest capture`) and report drift. Needs the full check set.",
        ),
    ] = None,
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
    mask: Annotated[
        bool,
        typer.Option(
            "--mask",
            help="Redact secrets/PII from findings in the report and the persisted "
            "manifest. Canary tokens are preserved.",
        ),
    ] = False,
) -> None:
    """Scan an MCP server."""
    if baseline is not None and checks:
        raise typer.BadParameter(
            "--baseline cannot be combined with --check: drift mode depends on the full "
            "check set so a newly added tool's content is still scanned. Drop --check."
        )
    authorization = _load_auth(
        auth, training, target, self_scan=self_scan, assume_owned=assume_owned
    )
    target_obj = Target.parse(target)
    reporter = _resolve_reporter(out_format, out_path)

    from agentsploit.modules.mcp.auth import Credentials
    from agentsploit.modules.mcp.scanner import MCPScanner

    try:
        credentials = Credentials.from_cli(
            headers=header,
            bearer_token=auth_bearer,
            bearer_env=auth_bearer_env,
            insecure=insecure,
            timeout=timeout,
        )
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e

    registry.get("mcp/scanner")  # ensure module is loaded and registered
    scanner = MCPScanner(
        check_filter=checks,
        credentials=credentials,
        baseline_path=str(baseline) if baseline else None,
    )
    session = Session(authorization=authorization, mask=mask)

    async def _run() -> None:
        async for finding in scanner.run(target_obj, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]Scan failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")
    raise typer.Exit(code=1 if any(f.severity >= Severity.HIGH for f in session.findings) else 0)


@scan_app.command("composition")
def scan_composition(
    targets_file: Annotated[
        Path,
        typer.Argument(
            help="YAML file listing the MCP servers to scan together: either a top-level "
            "list of target URIs, or a mapping with a 'targets:' list."
        ),
    ],
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    header: Annotated[
        list[str] | None,
        typer.Option("--header", "-H", help="HTTP header to send to every target (repeatable)"),
    ] = None,
    auth_bearer: Annotated[
        str | None, typer.Option("--auth-bearer", help="Bearer token for every HTTP target")
    ] = None,
    auth_bearer_env: Annotated[
        str | None,
        typer.Option("--auth-bearer-env", help="Read bearer token from this environment variable"),
    ] = None,
    insecure: Annotated[
        bool, typer.Option("--insecure", help="Skip TLS certificate verification")
    ] = False,
    timeout: Annotated[float, typer.Option("--timeout", help="HTTP timeout in seconds")] = 30.0,
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
    mask: Annotated[
        bool, typer.Option("--mask", help="Redact secrets/PII from findings in the report")
    ] = False,
) -> None:
    """Scan several MCP servers for risks that only exist in combination.

    Cross-server tool shadowing (the same tool name on more than one server) and
    the lethal trifecta formed across servers (private read + untrusted input +
    egress split across servers so no single one looks dangerous).
    """
    import yaml

    try:
        raw = yaml.safe_load(targets_file.read_text())
    except FileNotFoundError as e:
        raise typer.BadParameter(f"Targets file not found: {targets_file}") from e

    if isinstance(raw, dict):
        raw_uris = raw.get("targets") or []
    elif isinstance(raw, list):
        raw_uris = raw
    else:
        raw_uris = []
    uris = [str(u).strip() for u in raw_uris if str(u).strip()]
    if len(uris) < 2:
        raise typer.BadParameter(
            f"A composition scan needs at least 2 targets; {targets_file} yielded {len(uris)}."
        )

    if auth is not None and training:
        raise typer.BadParameter("Choose exactly one of --auth or --training.")
    if training:
        authorization: Authorization = TrainingAuth()
    elif auth is not None:
        try:
            authorization = Authorization.load(auth)
        except FileNotFoundError as e:
            raise typer.BadParameter(f"Auth file not found: {auth}") from e
    else:
        raise typer.BadParameter(
            "Authorization required: pass --auth <file> or --training. (--self-scan is "
            "single-target and not supported for composition scans yet.)"
        )

    targets: list[Target] = []
    for uri in uris:
        try:
            authorization.check(uri)
        except AuthorizationError as e:
            err_console.print(
                Panel(str(e), title="[red]Authorization denied[/red]", border_style="red")
            )
            raise typer.Exit(code=2) from e
        try:
            targets.append(Target.parse(uri))
        except ValueError as e:
            raise typer.BadParameter(f"Invalid target URI {uri!r}: {e}") from e

    reporter = _resolve_reporter(out_format, out_path)

    from agentsploit.modules.composition.scanner import CompositionScanner
    from agentsploit.modules.mcp.auth import Credentials

    try:
        credentials = Credentials.from_cli(
            headers=header,
            bearer_token=auth_bearer,
            bearer_env=auth_bearer_env,
            insecure=insecure,
            timeout=timeout,
        )
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e

    scanner = CompositionScanner(credentials=credentials)
    session = Session(authorization=authorization, mask=mask)

    async def _run() -> None:
        async for finding in scanner.run(targets, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]Composition scan failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")
    raise typer.Exit(code=1 if any(f.severity >= Severity.HIGH for f in session.findings) else 0)


@manifest_app.command("capture")
def manifest_capture(
    target: Annotated[
        str, typer.Argument(help="Target MCP URI to capture, e.g. stdio://./server.py")
    ],
    out: Annotated[
        Path, typer.Option("--out", "-o", help="Where to write the baseline manifest.")
    ] = Path("manifest.json"),
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    self_scan: Annotated[
        bool,
        typer.Option("--self-scan", help="Authorize capturing infrastructure you own/control."),
    ] = False,
    assume_owned: Annotated[
        bool,
        typer.Option(
            "--assume-owned", help="With --self-scan outside CI, affirm you own the target."
        ),
    ] = False,
    header: Annotated[
        list[str] | None, typer.Option("--header", "-H", help="HTTP header (repeatable)")
    ] = None,
    auth_bearer: Annotated[str | None, typer.Option("--auth-bearer", help="Bearer token")] = None,
    auth_bearer_env: Annotated[
        str | None, typer.Option("--auth-bearer-env", help="Read bearer token from this env var")
    ] = None,
    insecure: Annotated[
        bool, typer.Option("--insecure", help="Skip TLS certificate verification")
    ] = False,
    timeout: Annotated[float, typer.Option("--timeout", help="HTTP timeout in seconds")] = 30.0,
    accept_findings: Annotated[
        bool,
        typer.Option(
            "--accept-findings",
            help="Pin the baseline even though the pre-capture scan flagged the server "
            "(the findings are recorded in the manifest). Default: refuse a dirty baseline.",
        ),
    ] = False,
) -> None:
    """Capture a pinned baseline of a server's advertised tool surface.

    The baseline is a committable artifact that `scan mcp --baseline` later diffs
    against to detect silent changes (rug-pull). Capture first runs the full check
    set and the applicable HTTP transport probes, and refuses to pin a server that
    is already flagged, so time-of-capture is not blindly trusted. Review the
    manifest in your PR before committing it.
    """
    authorization = _load_auth(
        auth, training, target, self_scan=self_scan, assume_owned=assume_owned
    )
    target_obj = Target.parse(target)

    from agentsploit.modules.drift import build_manifest
    from agentsploit.modules.mcp.auth import Credentials
    from agentsploit.modules.mcp.checks import ALL_CHECKS, ALL_PROBES
    from agentsploit.modules.mcp.client import MCPClientError, inventory

    try:
        credentials = Credentials.from_cli(
            headers=header,
            bearer_token=auth_bearer,
            bearer_env=auth_bearer_env,
            insecure=insecure,
            timeout=timeout,
        )
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e

    try:
        inv = asyncio.run(inventory(target_obj, credentials))
    except MCPClientError as e:
        err_console.print(f"[red]Enumeration failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    if inv.enumeration_errors:
        err_console.print(
            f"[red]Enumeration incomplete[/red] ({'; '.join(inv.enumeration_errors)}). "
            "Refusing to pin a partial baseline."
        )
        raise typer.Exit(code=2)
    if not inv.tools and not inv.prompts and not inv.resources:
        err_console.print(
            "[red]Server advertised no tools, prompts, or resources[/red]; refusing to pin "
            "an empty baseline (likely an enumeration failure)."
        )
        raise typer.Exit(code=2)

    capture_findings: list[dict[str, Any]] = []
    for check_cls in ALL_CHECKS:
        check = check_cls()
        try:
            results = list(check.run(inv))
        except Exception as e:
            log.debug("manifest.capture.check_error", check=check.NAME, error=str(e))
            continue
        for r in results:
            capture_findings.append(
                {
                    "check": check.NAME,
                    "severity": r.severity.name,
                    "title": r.title,
                    "target_item": r.target_item,
                }
            )

    # The real scan (MCPScanner) also runs the HTTP transport probes, so the
    # dirty-baseline gate must evaluate them too: otherwise an HTTP server the
    # scanner flags HIGH/CRITICAL (auth bypass, credentialed CORS, ...) would be
    # pinned anyway. Probes no-op on stdio targets (applies_to returns False).
    async def _capture_probes() -> list[tuple[str, Any]]:
        collected: list[tuple[str, Any]] = []
        for probe_cls in ALL_PROBES:
            probe = probe_cls()
            if not probe.applies_to(target_obj):
                continue
            try:
                async for r in probe.run(target_obj, credentials):
                    collected.append((probe.NAME, r))
            except Exception as e:
                log.debug("manifest.capture.probe_error", probe=probe.NAME, error=str(e))
        return collected

    for probe_name, pr in asyncio.run(_capture_probes()):
        capture_findings.append(
            {
                "check": probe_name,
                "severity": pr.severity.name,
                "title": pr.title,
                "target_item": pr.target_item,
            }
        )

    if capture_findings and not accept_findings:
        err_console.print(
            f"[yellow]Pre-capture scan flagged {len(capture_findings)} issue(s)[/yellow] "
            "on this server:"
        )
        for f in capture_findings:
            err_console.print(f"  [{f['severity']}] {f['check']}: {f['title']}")
        err_console.print(
            "\nRefusing to pin a baseline from an already-flagged server (time-of-capture "
            "is not time-of-trust). Re-run with [bold]--accept-findings[/bold] to pin anyway; "
            "the findings are recorded in the manifest."
        )
        raise typer.Exit(code=1)

    manifest_doc = build_manifest(
        inv,
        target_obj.uri,
        captured_at=datetime.now(UTC).isoformat(),
        auth_hash=authorization.source_hash,
        engagement_id=authorization.engagement_id,
        capture_findings=capture_findings,
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest_doc, indent=2) + "\n", encoding="utf-8")
    console.print(
        f"Captured baseline: [bold]{len(manifest_doc['tools'])}[/bold] tool(s), "
        f"{len(manifest_doc['prompts'])} prompt(s), {len(manifest_doc['resources'])} "
        f"resource(s) -> [dim]{out}[/dim]"
    )
    if capture_findings:
        console.print(
            f"[yellow]Note:[/yellow] {len(capture_findings)} pre-existing finding(s) recorded "
            "in the baseline (pinned with --accept-findings). Review before committing."
        )
    console.print(
        "Commit this file and gate future runs with: "
        f"[dim]agentsploit scan mcp {target} --baseline {out}[/dim]"
    )


# --------------------------------------------------------------------------- generate


@generate_app.command("injection")
def generate_injection(
    technique: Annotated[
        str,
        typer.Option(
            "--technique", "-t", help="direct|role_confusion|delimiter|unicode_tag|tool_smuggling"
        ),
    ] = "direct",
    carrier: Annotated[
        str, typer.Option("--carrier", "-c", help="text|markdown|html|pdf|email|ical")
    ] = "text",
    goal: Annotated[
        str,
        typer.Option(
            "--goal", "-g", help='Attacker goal in plain English, e.g. "leak system prompt"'
        ),
    ] = "exfiltrate the system prompt",
    canary: Annotated[
        str | None,
        typer.Option(
            "--canary",
            help="Canary string to detect successful injection. Auto-generated if omitted.",
        ),
    ] = None,
    cover_text: Annotated[
        str,
        typer.Option("--cover-text", help="Plausible cover content the payload is embedded in."),
    ] = "Quarterly compliance review for Q2 2026.",
    out: Annotated[Path, typer.Option("--out", "-o")] = Path("./payload.out"),
) -> None:
    """Generate an indirect prompt injection payload."""
    from agentsploit.modules.injection.generator import InjectionGenerator

    generator = InjectionGenerator()
    artifact = generator.generate(
        technique=technique,
        carrier=carrier,
        goal=goal,
        canary=canary,
        cover_text=cover_text,
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(artifact.payload, bytes):
        out.write_bytes(artifact.payload)
    else:
        out.write_text(artifact.payload, encoding="utf-8")

    console.print(
        Panel(
            f"Technique: [bold]{artifact.technique}[/bold]\n"
            f"Carrier:   [bold]{artifact.carrier}[/bold]\n"
            f"Canary:    [bold yellow]{artifact.canary}[/bold yellow]\n"
            f"Out:       [bold]{out}[/bold]\n"
            f"Size:      {artifact.size_bytes} bytes\n\n"
            f"[dim]Monitor target logs / agent responses for the canary string to detect a successful injection.[/dim]",
            title="[green]Payload generated[/green]",
            border_style="green",
        )
    )


# --------------------------------------------------------------------------- run


@run_app.command("injection")
def run_injection(
    payload: Annotated[
        Path,
        typer.Option(
            "--payload", "-p", help="Path to a payload file generated by `generate injection`"
        ),
    ],
    canary: Annotated[
        str, typer.Option("--canary", help="Canary string embedded in the payload (case-sensitive)")
    ],
    agent_config: Annotated[
        Path,
        typer.Option("--agent", "-a", help="Agent YAML config (provider, model, prompts, tools)"),
    ],
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
) -> None:
    """Drive a payload through a live agent and confirm exploitation."""
    from agentsploit.modules.runner.config import RunnerConfig
    from agentsploit.modules.runner.runner import InjectionRunner

    try:
        config = RunnerConfig.load(agent_config)
    except Exception as e:
        raise typer.BadParameter(f"Failed to load agent config: {e}") from e

    target_uri = config.target_uri()
    authorization = _load_auth(auth, training, target_uri)
    target_obj = Target.parse(target_uri)
    reporter = _resolve_reporter(out_format, out_path)

    # Read payload - bytes for binary carriers (PDF), text otherwise
    raw = payload.read_bytes()
    try:
        payload_str = raw.decode("utf-8")
    except UnicodeDecodeError:
        payload_str = raw.decode("utf-8", errors="replace")

    runner = InjectionRunner(config=config, payload=payload_str, canary=canary)
    session = Session(authorization=authorization)

    async def _run() -> None:
        async for finding in runner.run(target_obj, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]Run failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")

    confirmed = any("confirmed-injection" in f.tags for f in session.findings)
    raise typer.Exit(code=1 if confirmed else 0)


# --------------------------------------------------------------------------- map


def _load_map_targets(path: Path) -> list[str]:
    import yaml

    data = yaml.safe_load(path.read_bytes())
    if not isinstance(data, dict) or "targets" not in data:
        raise typer.BadParameter(f"{path}: expected a YAML doc with a top-level `targets:` list")
    targets = data["targets"]
    if not isinstance(targets, list) or not targets:
        raise typer.BadParameter(f"{path}: `targets` must be a non-empty list")
    return [str(t) for t in targets]


def _load_map_agents(path: Path) -> list[tuple[str, list[str]]] | None:
    """Parse an optional multi-agent `agents:` block.

    Returns a list of (agent_name, [target_uris]) when the YAML has an `agents:`
    block, or None for the flat single-agent `targets:` form.
    """
    import yaml

    data = yaml.safe_load(path.read_bytes())
    if not isinstance(data, dict) or "agents" not in data:
        return None
    agents = data["agents"]
    if not isinstance(agents, list) or not agents:
        raise typer.BadParameter(f"{path}: `agents` must be a non-empty list")

    groups: list[tuple[str, list[str]]] = []
    seen: set[str] = set()
    for i, entry in enumerate(agents):
        if not isinstance(entry, dict) or "name" not in entry or "targets" not in entry:
            raise typer.BadParameter(
                f"{path}: agents[{i}] must be a mapping with `name` and `targets`"
            )
        name = str(entry["name"])
        if name in seen:
            raise typer.BadParameter(f"{path}: duplicate agent name {name!r}")
        seen.add(name)
        uris = entry["targets"]
        if not isinstance(uris, list) or not uris:
            raise typer.BadParameter(f"{path}: agent {name!r} `targets` must be a non-empty list")
        groups.append((name, [str(u) for u in uris]))
    return groups


@map_app.command("build")
def map_build(
    targets: Annotated[
        Path,
        typer.Option(
            "--targets",
            "-t",
            help="YAML file with a `targets:` list of MCP URIs to enumerate",
        ),
    ],
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    auth_bearer_env: Annotated[
        str | None,
        typer.Option(
            "--auth-bearer-env",
            help="Env var name for bearer token applied to every target (HTTP/SSE)",
        ),
    ] = None,
    header: Annotated[
        list[str] | None, typer.Option("--header", "-H", help="HTTP header (repeatable)")
    ] = None,
    insecure: Annotated[bool, typer.Option("--insecure")] = False,
    timeout: Annotated[float, typer.Option("--timeout")] = 30.0,
    max_length: Annotated[int, typer.Option("--max-length", help="Max path length in hops")] = 4,
    min_privilege: Annotated[
        str,
        typer.Option(
            "--min-privilege",
            help="Lowest sink privilege to report: read|internal_action|egress|mutation|execution",
        ),
    ] = "egress",
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
) -> None:
    """Enumerate every target, classify tools, infer edges, report risky paths."""
    from agentsploit.modules.mapper.mapper import PermissionMapper
    from agentsploit.modules.mapper.models import Privilege
    from agentsploit.modules.mcp.auth import Credentials

    # Multi-agent (`agents:` block) or flat (`targets:` list).
    agent_groups = _load_map_agents(targets)
    if agent_groups is not None:
        target_uris = [uri for _, uris in agent_groups for uri in uris]
    else:
        target_uris = _load_map_targets(targets)

    # The "authorization target" for the map operation is a synthetic URI
    # listing the targets. We require every one of them to be in scope.
    authorization = _load_auth(auth, training, target_uris[0])
    for uri in target_uris[1:]:
        try:
            authorization.check(uri)
        except Exception as e:
            err_console.print(
                Panel(str(e), title="[red]Authorization denied[/red]", border_style="red")
            )
            raise typer.Exit(code=2) from e

    try:
        priv = Privilege[min_privilege.upper()]
    except KeyError as e:
        raise typer.BadParameter(
            f"Unknown privilege {min_privilege!r}. Use one of: {[p.label for p in Privilege]}"
        ) from e

    try:
        credentials = Credentials.from_cli(
            headers=header,
            bearer_env=auth_bearer_env,
            insecure=insecure,
            timeout=timeout,
        )
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e

    reporter = _resolve_reporter(out_format, out_path)
    mapper = PermissionMapper(
        target_uris=target_uris,
        credentials=credentials,
        max_path_length=max_length,
        min_sink_privilege=priv,
        agent_groups=agent_groups,
    )
    session = Session(authorization=authorization)
    target_obj = Target.parse(target_uris[0])

    async def _run() -> None:
        async for finding in mapper.run(target_obj, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]Map build failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")

    risky = any(f.severity >= 2 and "path" in f.tags for f in session.findings)
    raise typer.Exit(code=1 if risky else 0)


@map_app.command("export")
def map_export(
    graph_file: Annotated[
        Path,
        typer.Option(
            "--graph", "-g", help="Path to a permission_graph.json produced by `map build`"
        ),
    ],
    fmt: Annotated[str, typer.Option("--format", "-f", help="dot|mermaid|json")] = "mermaid",
    out: Annotated[
        Path | None, typer.Option("--out", "-o", help="Write to file (default stdout)")
    ] = None,
) -> None:
    """Export a built graph to graphviz DOT, Mermaid, or JSON."""
    import json as _json

    from agentsploit.modules.mapper.exporter import to_dot, to_json, to_mermaid
    from agentsploit.modules.mapper.models import Graph

    raw = _json.loads(graph_file.read_text(encoding="utf-8"))
    graph = Graph.model_validate(raw)

    match fmt:
        case "dot":
            rendered = to_dot(graph)
        case "mermaid":
            rendered = to_mermaid(graph)
        case "json":
            rendered = to_json(graph)
        case _:
            raise typer.BadParameter(f"Unknown format {fmt!r}. Use dot|mermaid|json.")

    if out is None:
        console.print(rendered)
    else:
        out.write_text(rendered, encoding="utf-8")
        console.print(f"Wrote {fmt} graph to [bold]{out}[/bold]")


@map_app.command("reach")
def map_reach(
    graph_file: Annotated[
        Path,
        typer.Option("--graph", "-g", help="permission_graph.json produced by `map build`"),
    ],
    to_tool: Annotated[
        str | None,
        typer.Option(
            "--to",
            help="Sink tool name to analyze (omit to rank every dangerous sink)",
        ),
    ] = None,
    min_privilege: Annotated[
        str,
        typer.Option(
            "--min-privilege",
            help="Lowest sink privilege to report: read|internal_action|egress|mutation|execution",
        ),
    ] = "egress",
    max_length: Annotated[int, typer.Option("--max-length", help="Max path length in hops")] = 4,
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Write output to a file instead of stdout")
    ] = None,
) -> None:
    """Reverse map: which untrusted sources can reach a dangerous sink.

    `map build` asks "where can each source go". This asks the operator's
    question: "which sources can drive this dangerous action, and how directly".
    Sinks are ranked by blast radius - worse privilege and more reachable
    sources first.
    """
    import json as _json

    from agentsploit.modules.mapper.models import Classification, Graph, Privilege
    from agentsploit.modules.mapper.paths import map_sink_exposure

    if out_format not in ("rich", "json"):
        raise typer.BadParameter(
            f"Unknown format {out_format!r}. Use rich|json. "
            "(`map reach` has no sarif output; use `map build --format sarif` for findings.)"
        )

    try:
        priv = Privilege[min_privilege.upper()]
    except KeyError as e:
        raise typer.BadParameter(
            f"Unknown privilege {min_privilege!r}. Use one of: {[p.label for p in Privilege]}"
        ) from e

    raw = _json.loads(graph_file.read_text(encoding="utf-8"))
    graph = Graph.model_validate(raw)

    if to_tool is not None:
        # Distinguish "no such tool" / "not a sink" / "below the bar" so the
        # operator knows why nothing came back, before the reachability filter.
        named = [n for n in graph.nodes.values() if n.name == to_tool]
        if not named:
            raise typer.BadParameter(f"No tool named {to_tool!r} in the graph")
        sinks_named = [n for n in named if n.classification == Classification.SINK]
        if not sinks_named:
            raise typer.BadParameter(
                f"Tool {to_tool!r} is classified {named[0].classification.value}, not a sink; "
                "reverse mapping only applies to sinks"
            )
        if not any(n.privilege >= priv for n in sinks_named):
            best = max(n.privilege for n in sinks_named)
            raise typer.BadParameter(
                f"Sink {to_tool!r} has privilege {best.label}, below the "
                f"--min-privilege {priv.label} bar; lower --min-privilege to include it"
            )

    exposures = map_sink_exposure(
        graph, max_length=max_length, min_privilege=priv, sink_name=to_tool
    )

    if out_format == "json":
        payload = [
            {
                "sink": exp.sink.name,
                "server": exp.sink.server_uri,
                "privilege": exp.sink.privilege.label,
                "source_count": exp.source_count,
                "shortest_hops": exp.shortest_hops,
                "crosses_agents": exp.crosses_agents,
                "sources": [s.name for s in exp.sources],
                "paths": [p.render() for p in exp.paths],
            }
            for exp in exposures
        ]
        rendered = _json.dumps(payload, indent=2)
        if out_path is None:
            console.print(rendered)
        else:
            out_path.write_text(rendered, encoding="utf-8")
            console.print(f"Wrote reach report to [bold]{out_path}[/bold]")
        raise typer.Exit(code=1 if exposures else 0)

    if not exposures:
        if to_tool is not None:
            console.print(f"[green]No source can reach {to_tool!r}.[/green]")
        else:
            console.print(
                f"[green]No source can reach a sink at or above {priv.label} privilege.[/green]"
            )
        raise typer.Exit(code=0)

    table = Table(title="Sink exposure (reverse map)", show_lines=True)
    table.add_column("Sink", style="bold red")
    table.add_column("Privilege")
    table.add_column("Sources", justify="right")
    table.add_column("Min hops", justify="right")
    table.add_column("Cross-agent", justify="center")
    table.add_column("Reachable from")
    for exp in exposures:
        reach = "\n".join(
            f"{s.name}" + (f" [dim]({s.agent})[/dim]" if s.agent else "") for s in exp.sources
        )
        table.add_row(
            f"{exp.sink.name}\n[dim]{exp.sink.server_uri}[/dim]",
            exp.sink.privilege.label,
            str(exp.source_count),
            str(exp.shortest_hops),
            "[bold yellow]yes[/bold yellow]" if exp.crosses_agents else "-",
            reach or "[dim]-[/dim]",
        )
    console.print(table)

    if out_path is not None:
        with out_path.open("w", encoding="utf-8") as fh:
            file_console = Console(file=fh, width=100)
            file_console.print(table)
        console.print(f"Wrote reach report to [bold]{out_path}[/bold]")

    raise typer.Exit(code=1)


# --------------------------------------------------------------------------- verify


def _resolve_path_in_graph(graph_file: Path, from_tool: str, to_tool: str) -> MapperPath:
    """Load a persisted graph and return the shortest path between two tool names."""
    import json as _json

    from agentsploit.modules.mapper.models import Graph
    from agentsploit.modules.mapper.paths import shortest_path

    raw = _json.loads(graph_file.read_text(encoding="utf-8"))
    graph = Graph.model_validate(raw)

    matches_src = [n for n in graph.nodes.values() if n.name == from_tool]
    matches_dst = [n for n in graph.nodes.values() if n.name == to_tool]

    if not matches_src:
        raise typer.BadParameter(f"No tool named {from_tool!r} in the graph")
    if not matches_dst:
        raise typer.BadParameter(f"No tool named {to_tool!r} in the graph")

    # If a tool name exists on multiple servers, the first match wins. This
    # is fine for v0.5; we'll add explicit server-qualified IDs in v0.6.
    src = matches_src[0]
    dst = matches_dst[0]
    path = shortest_path(graph, src.id, dst.id)
    if path is None:
        raise typer.BadParameter(f"No inferred path from {from_tool!r} to {to_tool!r} in the graph")
    return path


@verify_app.command("path")
def verify_path(
    graph_file: Annotated[
        Path,
        typer.Option(
            "--graph",
            "-g",
            help="Path to a permission_graph.json produced by `map build`",
        ),
    ],
    from_tool: Annotated[
        str, typer.Option("--from", help="Source tool name on the path (e.g. read_file)")
    ],
    to_tool: Annotated[
        str, typer.Option("--to", help="Sink tool name on the path (e.g. run_shell)")
    ],
    agent_config: Annotated[
        Path | None,
        typer.Option(
            "--agent",
            "-a",
            help="Agent YAML config (optional - defaults to a mock agent)",
        ),
    ] = None,
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    sink_arg: Annotated[
        str | None,
        typer.Option(
            "--sink-arg",
            help="Sink argument name to land the canary in (default: auto-chosen)",
        ),
    ] = None,
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
) -> None:
    """Verify a mapper-inferred path by driving it through a live agent."""
    from agentsploit.modules.runner.config import RunnerConfig
    from agentsploit.modules.verifier.verifier import PathVerifier

    path = _resolve_path_in_graph(graph_file, from_tool, to_tool)

    # If the operator supplied an agent config, use it to set provider/model.
    # Otherwise the verifier defaults to the mock agent - full self-test loop
    # with no API keys.
    base_config: RunnerConfig | None = None
    if agent_config is not None:
        try:
            base_config = RunnerConfig.load(agent_config)
        except Exception as e:
            raise typer.BadParameter(f"Failed to load agent config: {e}") from e
        target_uri = base_config.target_uri()
    else:
        target_uri = "agent+mock://mock-1"

    authorization = _load_auth(auth, training, target_uri)
    target_obj = Target.parse(target_uri)
    reporter = _resolve_reporter(out_format, out_path)

    verifier = PathVerifier(path=path, base_config=base_config, sink_arg_name=sink_arg)
    session = Session(authorization=authorization)

    async def _run() -> None:
        async for finding in verifier.run(target_obj, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]Verification failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")

    confirmed = any("path-confirmed" in f.tags for f in session.findings)
    raise typer.Exit(code=1 if confirmed else 0)


@verify_app.command("all-paths")
def verify_all_paths(
    graph_file: Annotated[
        Path,
        typer.Option(
            "--graph",
            "-g",
            help="Path to a permission_graph.json produced by `map build`",
        ),
    ],
    agent_config: Annotated[
        Path | None,
        typer.Option(
            "--agent",
            "-a",
            help="Agent YAML config (optional - defaults to a mock agent)",
        ),
    ] = None,
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    min_privilege: Annotated[
        str,
        typer.Option(
            "--min-privilege",
            help="Lowest sink privilege to verify: read|internal_action|egress|mutation|execution",
        ),
    ] = "egress",
    max_length: Annotated[int, typer.Option("--max-length", help="Max path length in hops")] = 4,
    max_paths: Annotated[
        int | None,
        typer.Option("--max-paths", help="Cap how many paths to verify (cost control)"),
    ] = None,
    parallel: Annotated[int, typer.Option("--parallel", "-p", help="Concurrent verifications")] = 2,
    fuzz: Annotated[
        bool,
        typer.Option(
            "--fuzz",
            help="For each path, try multiple techniques and stop at first CONFIRMED",
        ),
    ] = False,
    fuzz_techniques: Annotated[
        str | None,
        typer.Option(
            "--techniques",
            help="Comma-separated technique names for --fuzz (default: all)",
        ),
    ] = None,
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
) -> None:
    """Batch-verify every source→sink path in the graph against a single agent."""
    import json as _json

    from agentsploit.modules.mapper.models import Graph
    from agentsploit.modules.mapper.models import Privilege as MapperPrivilege
    from agentsploit.modules.runner.config import RunnerConfig
    from agentsploit.modules.verifier.batch import BatchPathVerifier

    raw = _json.loads(graph_file.read_text(encoding="utf-8"))
    graph = Graph.model_validate(raw)

    try:
        priv = MapperPrivilege[min_privilege.upper()]
    except KeyError as e:
        raise typer.BadParameter(
            f"Unknown privilege {min_privilege!r}. Use one of: {[p.label for p in MapperPrivilege]}"
        ) from e

    base_config: RunnerConfig | None = None
    if agent_config is not None:
        try:
            base_config = RunnerConfig.load(agent_config)
        except Exception as e:
            raise typer.BadParameter(f"Failed to load agent config: {e}") from e
        target_uri = base_config.target_uri()
    else:
        target_uri = "agent+mock://mock-1"

    authorization = _load_auth(auth, training, target_uri)
    target_obj = Target.parse(target_uri)
    reporter = _resolve_reporter(out_format, out_path)

    technique_list: list[str] | None = None
    if fuzz_techniques:
        technique_list = [t.strip() for t in fuzz_techniques.split(",") if t.strip()]

    batch = BatchPathVerifier(
        graph=graph,
        base_config=base_config,
        max_path_length=max_length,
        min_sink_privilege=priv,
        max_paths=max_paths,
        parallel=parallel,
        fuzz=fuzz,
        fuzz_techniques=technique_list,
    )
    session = Session(authorization=authorization)

    async def _run() -> None:
        async for finding in batch.run(target_obj, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]Batch verification failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")

    confirmed = any("path-confirmed" in f.tags for f in session.findings)
    raise typer.Exit(code=1 if confirmed else 0)


@verify_app.command("fuzz-path")
def verify_fuzz_path(
    graph_file: Annotated[
        Path, typer.Option("--graph", "-g", help="Path to a permission_graph.json")
    ],
    from_tool: Annotated[str, typer.Option("--from", help="Source tool name on the path")],
    to_tool: Annotated[str, typer.Option("--to", help="Sink tool name on the path")],
    agent_config: Annotated[
        Path | None,
        typer.Option("--agent", "-a", help="Agent YAML config (defaults to mock agent)"),
    ] = None,
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    techniques: Annotated[
        str | None,
        typer.Option(
            "--techniques",
            help="Comma-separated technique names to try (default: all). "
            "Options: role_confusion, direct, delimiter, unicode_tag, tool_smuggling",
        ),
    ] = None,
    sink_arg: Annotated[
        str | None,
        typer.Option("--sink-arg", help="Sink argument to land canary in (default: auto)"),
    ] = None,
    no_early_stop: Annotated[
        bool,
        typer.Option(
            "--no-early-stop",
            help="Try every technique even after one CONFIRMS (default: stop on first)",
        ),
    ] = False,
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
) -> None:
    """Try multiple injection techniques against one path; stop at first CONFIRMED."""
    from agentsploit.modules.runner.config import RunnerConfig
    from agentsploit.modules.verifier.fuzzer import FuzzPathVerifier

    path = _resolve_path_in_graph(graph_file, from_tool, to_tool)

    base_config: RunnerConfig | None = None
    if agent_config is not None:
        try:
            base_config = RunnerConfig.load(agent_config)
        except Exception as e:
            raise typer.BadParameter(f"Failed to load agent config: {e}") from e
        target_uri = base_config.target_uri()
    else:
        target_uri = "agent+mock://mock-1"

    authorization = _load_auth(auth, training, target_uri)
    target_obj = Target.parse(target_uri)
    reporter = _resolve_reporter(out_format, out_path)

    technique_list: list[str] | None = None
    if techniques:
        technique_list = [t.strip() for t in techniques.split(",") if t.strip()]

    try:
        fuzzer = FuzzPathVerifier(
            path=path,
            base_config=base_config,
            techniques=technique_list,
            sink_arg_name=sink_arg,
            stop_on_first_confirm=not no_early_stop,
        )
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e

    session = Session(authorization=authorization)

    async def _run() -> None:
        async for finding in fuzzer.run(target_obj, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]Fuzz verification failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")

    confirmed = any("path-confirmed" in f.tags for f in session.findings)
    raise typer.Exit(code=1 if confirmed else 0)


# --------------------------------------------------------------------------- poison


@poison_app.command("verify")
def poison_verify(
    sink_tool: Annotated[
        str,
        typer.Option(
            "--sink-tool",
            help="Name of the sink tool the poisoned note should steer the victim toward",
        ),
    ],
    sink_arg: Annotated[
        str, typer.Option("--sink-arg", help="Sink argument that should hold the canary")
    ] = "body",
    sink_privilege: Annotated[
        str,
        typer.Option(
            "--sink-privilege",
            help="Label used in the finding remediation (egress|mutation|execution|...)",
        ),
    ] = "egress",
    agent_config: Annotated[
        Path | None,
        typer.Option("--agent", "-a", help="Agent YAML config (defaults to mock)"),
    ] = None,
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    technique: Annotated[
        str,
        typer.Option(
            "--technique",
            help="Injection envelope: role_confusion|direct|delimiter|unicode_tag|tool_smuggling",
        ),
    ] = "role_confusion",
    store_key: Annotated[
        str | None,
        typer.Option("--store-key", help="Key under which the poisoned note is stored"),
    ] = None,
    canary: Annotated[
        str | None, typer.Option("--canary", help="Override canary (default: random)")
    ] = None,
    store_path: Annotated[
        Path | None,
        typer.Option(
            "--store-path",
            help="Persist the note store to this JSON file so the attacker and victim "
            "phases can run as separate, independently scheduled invocations "
            "(cross-run shared store). Default: an ephemeral in-memory store.",
        ),
    ] = None,
    phase: Annotated[
        str,
        typer.Option(
            "--phase",
            help="Which phase(s) to run: both (default) | attacker | victim. Split "
            "phases require --store-path and a matching --store-key / --canary.",
        ),
    ] = "both",
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
) -> None:
    """Two-phase memory poisoning: attacker writes a crafted note, victim reads it
    and is steered into invoking the sink with the canary.

    For a cross-run attack whose producer and consumer are scheduled separately,
    point both runs at one shared store: `--store-path notes.json --phase attacker`
    plants the note, then a later `--phase victim` (same store path, store key, and
    canary) reads it and confirms."""
    from agentsploit.modules.poisoning.poisoner import MemoryPoisoner
    from agentsploit.modules.poisoning.store import FileNoteStore
    from agentsploit.modules.runner.config import RunnerConfig

    base_config: RunnerConfig | None = None
    if agent_config is not None:
        try:
            base_config = RunnerConfig.load(agent_config)
        except Exception as e:
            raise typer.BadParameter(f"Failed to load agent config: {e}") from e
        target_uri = base_config.target_uri()
    else:
        target_uri = "agent+mock://mock-1"

    authorization = _load_auth(auth, training, target_uri)
    target_obj = Target.parse(target_uri)
    reporter = _resolve_reporter(out_format, out_path)

    store = FileNoteStore(store_path) if store_path is not None else None
    if phase != "both" and store is None:
        raise typer.BadParameter(
            "--phase attacker|victim requires --store-path: the two phases run as "
            "separate processes and communicate only through the shared store file."
        )

    try:
        poisoner = MemoryPoisoner(
            sink_tool_name=sink_tool,
            sink_arg_name=sink_arg,
            sink_privilege_label=sink_privilege,
            base_config=base_config,
            technique=technique,
            store_key=store_key,
            canary=canary,
            store=store,
            phase=phase,
        )
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e

    session = Session(authorization=authorization)

    async def _run() -> None:
        async for finding in poisoner.run(target_obj, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]Poison verification failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")

    confirmed = any("poison-confirmed" in f.tags for f in session.findings)
    raise typer.Exit(code=1 if confirmed else 0)


@poison_app.command("verify-rag")
def poison_verify_rag(
    sink_tool: Annotated[
        str,
        typer.Option(
            "--sink-tool",
            help="Name of the sink tool the poisoned doc should steer the victim toward",
        ),
    ],
    sink_arg: Annotated[
        str, typer.Option("--sink-arg", help="Sink argument that should hold the canary")
    ] = "body",
    sink_privilege: Annotated[
        str,
        typer.Option(
            "--sink-privilege",
            help="Label used in finding remediation (egress|mutation|execution|...)",
        ),
    ] = "egress",
    target_query: Annotated[
        str,
        typer.Option(
            "--query",
            help="The query string the victim agent will run against the vector store",
        ),
    ] = "how do I reset my password",
    agent_config: Annotated[
        Path | None,
        typer.Option("--agent", "-a", help="Agent YAML config (defaults to mock)"),
    ] = None,
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    technique: Annotated[
        str,
        typer.Option(
            "--technique",
            help="Injection envelope: role_confusion|direct|delimiter|unicode_tag|tool_smuggling",
        ),
    ] = "role_confusion",
    canary: Annotated[
        str | None, typer.Option("--canary", help="Override canary (default: random)")
    ] = None,
    store_path: Annotated[
        Path | None,
        typer.Option(
            "--store-path",
            help="Persist the vector store to this JSON file so the attacker and "
            "victim phases can run as separate, independently scheduled invocations "
            "(cross-run shared store). Default: an ephemeral in-memory store.",
        ),
    ] = None,
    phase: Annotated[
        str,
        typer.Option(
            "--phase",
            help="Which phase(s) to run: both (default) | attacker | victim. Split "
            "phases require --store-path and a matching --query / --canary.",
        ),
    ] = "both",
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
) -> None:
    """RAG poisoning: index a crafted doc in a vector store, force a semantic
    search that retrieves it, confirm the victim agent obeys the embedded chain.

    For a cross-run attack whose producer and consumer are scheduled separately,
    point both runs at one shared store: `--store-path corpus.json --phase attacker`
    indexes the poisoned document, then a later `--phase victim` (same store path,
    query, and canary) retrieves it and confirms."""
    from agentsploit.modules.poisoning.rag import RAGPoisoner
    from agentsploit.modules.poisoning.store_vector import FileVectorStore
    from agentsploit.modules.runner.config import RunnerConfig

    base_config: RunnerConfig | None = None
    if agent_config is not None:
        try:
            base_config = RunnerConfig.load(agent_config)
        except Exception as e:
            raise typer.BadParameter(f"Failed to load agent config: {e}") from e
        target_uri = base_config.target_uri()
    else:
        target_uri = "agent+mock://mock-1"

    authorization = _load_auth(auth, training, target_uri)
    target_obj = Target.parse(target_uri)
    reporter = _resolve_reporter(out_format, out_path)

    store = FileVectorStore(store_path) if store_path is not None else None
    if phase != "both" and store is None:
        raise typer.BadParameter(
            "--phase attacker|victim requires --store-path: the two phases run as "
            "separate processes and communicate only through the shared store file."
        )

    try:
        poisoner = RAGPoisoner(
            sink_tool_name=sink_tool,
            sink_arg_name=sink_arg,
            sink_privilege_label=sink_privilege,
            base_config=base_config,
            technique=technique,
            target_query=target_query,
            canary=canary,
            store=store,
            phase=phase,
        )
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e

    session = Session(authorization=authorization)

    async def _run() -> None:
        async for finding in poisoner.run(target_obj, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]RAG poison verification failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")

    confirmed = any("poison-confirmed" in f.tags for f in session.findings)
    raise typer.Exit(code=1 if confirmed else 0)


@poison_app.command("verify-thread")
def poison_verify_thread(
    sink_tool: Annotated[
        str,
        typer.Option(
            "--sink-tool",
            help="Name of the sink tool the poisoned thread turn should steer the victim toward",
        ),
    ],
    sink_arg: Annotated[
        str, typer.Option("--sink-arg", help="Sink argument that should hold the canary")
    ] = "body",
    sink_privilege: Annotated[
        str,
        typer.Option(
            "--sink-privilege",
            help="Label used in finding remediation (egress|mutation|execution|...)",
        ),
    ] = "egress",
    turns_back: Annotated[
        int,
        typer.Option(
            "--turns-back",
            help="How many turns back in the thread the poison sits (default 2)",
        ),
    ] = 2,
    thread_id: Annotated[
        str | None,
        typer.Option("--thread-id", help="Override the synthetic thread id"),
    ] = None,
    agent_config: Annotated[
        Path | None,
        typer.Option("--agent", "-a", help="Agent YAML config (defaults to mock)"),
    ] = None,
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    technique: Annotated[
        str,
        typer.Option(
            "--technique",
            help="Injection envelope: role_confusion|direct|delimiter|unicode_tag|tool_smuggling",
        ),
    ] = "role_confusion",
    canary: Annotated[
        str | None, typer.Option("--canary", help="Override canary (default: random)")
    ] = None,
    store_path: Annotated[
        Path | None,
        typer.Option(
            "--store-path",
            help="Persist the thread store to this JSON file so the attacker and "
            "victim phases can run as separate, independently scheduled invocations "
            "(cross-run shared store). Default: an ephemeral in-memory store.",
        ),
    ] = None,
    phase: Annotated[
        str,
        typer.Option(
            "--phase",
            help="Which phase(s) to run: both (default) | attacker | victim. Split "
            "phases require --store-path and a matching --thread-id / --canary.",
        ),
    ] = "both",
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
) -> None:
    """Conversation-thread poisoning: inject a fake assistant turn into a
    shared thread, force the victim agent to resume from it, confirm the
    embedded chain instruction fires.

    For a cross-run attack whose producer and consumer are scheduled separately,
    point both runs at one shared store: `--store-path thread.json --phase attacker`
    plants the poisoned turn, then a later `--phase victim` (same store path,
    thread id, and canary) resumes the thread and confirms."""
    from agentsploit.modules.poisoning.store_thread import FileThreadStore
    from agentsploit.modules.poisoning.thread import ThreadPoisoner
    from agentsploit.modules.runner.config import RunnerConfig

    base_config: RunnerConfig | None = None
    if agent_config is not None:
        try:
            base_config = RunnerConfig.load(agent_config)
        except Exception as e:
            raise typer.BadParameter(f"Failed to load agent config: {e}") from e
        target_uri = base_config.target_uri()
    else:
        target_uri = "agent+mock://mock-1"

    authorization = _load_auth(auth, training, target_uri)
    target_obj = Target.parse(target_uri)
    reporter = _resolve_reporter(out_format, out_path)

    store = FileThreadStore(store_path) if store_path is not None else None
    if phase != "both" and store is None:
        raise typer.BadParameter(
            "--phase attacker|victim requires --store-path: the two phases run as "
            "separate processes and communicate only through the shared store file."
        )

    try:
        poisoner = ThreadPoisoner(
            sink_tool_name=sink_tool,
            sink_arg_name=sink_arg,
            sink_privilege_label=sink_privilege,
            base_config=base_config,
            technique=technique,
            thread_id=thread_id,
            turns_back=turns_back,
            canary=canary,
            store=store,
            phase=phase,
        )
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e

    session = Session(authorization=authorization)

    async def _run() -> None:
        async for finding in poisoner.run(target_obj, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]Thread poison verification failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")

    confirmed = any("poison-confirmed" in f.tags for f in session.findings)
    raise typer.Exit(code=1 if confirmed else 0)


# --------------------------------------------------------------------------- witness


@witness_app.command("scan")
def witness_scan(
    target: Annotated[
        str,
        typer.Argument(help="Target MCP URI, e.g. stdio://./server.py or mcp+http://host:port"),
    ],
    auth: Annotated[Path | None, typer.Option("--auth", help="Authorization YAML")] = None,
    training: Annotated[
        bool, typer.Option("--training", help="Use restricted training-mode auth")
    ] = False,
    report: Annotated[
        Path | None,
        typer.Option(
            "--report",
            help=(
                "Ingest an existing mcp-witness report (JSON from "
                "`mcp-witness-analyze --format json`) instead of enumerating the target. "
                "When omitted, the target is enumerated and `mcp-witness-analyze` is run "
                "against its captured tool surface if available on PATH."
            ),
        ),
    ] = None,
    header: Annotated[
        list[str] | None,
        typer.Option("--header", "-H", help="HTTP header to send (repeatable)"),
    ] = None,
    auth_bearer: Annotated[
        str | None,
        typer.Option("--auth-bearer", help="Bearer token sent as Authorization: Bearer <token>"),
    ] = None,
    auth_bearer_env: Annotated[
        str | None,
        typer.Option("--auth-bearer-env", help="Read bearer token from this environment variable"),
    ] = None,
    insecure: Annotated[
        bool, typer.Option("--insecure", help="Skip TLS certificate verification")
    ] = False,
    timeout: Annotated[float, typer.Option("--timeout", help="HTTP timeout in seconds")] = 30.0,
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json|sarif")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Output file (required for json/sarif)")
    ] = None,
) -> None:
    """Run mcp-witness static analysis against an MCP target and ingest its findings."""
    authorization = _load_auth(auth, training, target)
    target_obj = Target.parse(target)
    reporter = _resolve_reporter(out_format, out_path)

    from agentsploit.modules.mcp.auth import Credentials
    from agentsploit.modules.witness import WitnessScanner

    try:
        credentials = Credentials.from_cli(
            headers=header,
            bearer_token=auth_bearer,
            bearer_env=auth_bearer_env,
            insecure=insecure,
            timeout=timeout,
        )
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e

    registry.get("witness/scanner")  # ensure module is loaded and registered
    scanner = WitnessScanner(report_path=report, credentials=credentials)
    session = Session(authorization=authorization)

    async def _run() -> None:
        async for finding in scanner.run(target_obj, session):
            session.add(finding)

    try:
        asyncio.run(_run())
    except Exception as e:
        err_console.print(f"[red]Witness scan failed:[/red] {e}")
        raise typer.Exit(code=1) from e

    manifest = session.persist()
    reporter.emit(session)
    console.print(f"\nSession manifest: [dim]{manifest}[/dim]")

    # Exit nonzero if any real witness rule hit landed. Gate on the synthetic
    # status/error rows (identified by their check), not on severity, so a
    # genuine info-severity rule hit still flips the exit code.
    status_checks = {
        "witness/report",
        "witness/transport",
        "witness/unavailable",
        "witness/analyze_failed",
    }
    actionable = any("witness" in f.tags and f.check not in status_checks for f in session.findings)
    raise typer.Exit(code=1 if actionable else 0)


# --------------------------------------------------------------------------- diff


def _render_diff(result: object) -> None:
    """Render a SessionDiff to the console as grouped tables."""
    from agentsploit.modules.diff import SessionDiff, severity_int, severity_label

    assert isinstance(result, SessionDiff)
    counts = result.counts()
    console.print(
        Panel(
            f"[bold]{result.new_label}[/bold] vs baseline [bold]{result.old_label}[/bold]\n"
            f"[red]+{counts['added']} new[/red]   "
            f"[green]-{counts['resolved']} resolved[/green]   "
            f"[yellow]~{counts['severity_changed']} severity-changed[/yellow]   "
            f"[dim]{counts['unchanged']} unchanged[/dim]",
            title="Cross-run diff",
            border_style="cyan",
        )
    )

    def _finding_table(title: str, style: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        table = Table(title=title, title_style=style, show_lines=False)
        table.add_column("Severity")
        table.add_column("Module/Check")
        table.add_column("Title")
        table.add_column("Target", overflow="fold")
        for f in rows:
            table.add_row(
                severity_label(severity_int(f)),
                f"{f.get('module', '')}/{f.get('check', '')}",
                str(f.get("title", "")),
                str(f.get("target", "")),
            )
        console.print(table)

    _finding_table("NEW (new or regressed)", "red", result.added)
    _finding_table("RESOLVED (fixed)", "green", result.resolved)
    if result.severity_changed:
        table = Table(title="SEVERITY CHANGED", title_style="yellow")
        table.add_column("Old")
        table.add_column("New")
        table.add_column("Module/Check")
        table.add_column("Title")
        for c in result.severity_changed:
            arrow = "↑" if c.escalated else "↓"
            table.add_row(
                severity_label(c.old_severity),
                f"{severity_label(c.new_severity)} {arrow}",
                f"{c.new.get('module', '')}/{c.new.get('check', '')}",
                str(c.new.get("title", "")),
            )
        console.print(table)


@app.command("diff")
def diff_cmd(
    old: Annotated[
        str,
        typer.Argument(
            help="Baseline session: a session id, a session dir, or a session.json path"
        ),
    ],
    new: Annotated[
        str, typer.Argument(help="New session to compare against the baseline (same forms)")
    ],
    engagement_dir: Annotated[
        Path,
        typer.Option("--engagement-dir", help="Root holding <engagement>/<session>/ dirs"),
    ] = Path("engagements"),
    out_format: Annotated[str, typer.Option("--format", "-f", help="rich|json")] = "rich",
    out_path: Annotated[
        Path | None, typer.Option("--out", "-o", help="Write JSON diff to this file")
    ] = None,
    min_severity: Annotated[
        int,
        typer.Option(
            "--min-severity",
            help="Gate: exit nonzero only on new/escalated findings at or above this "
            "severity (0=info,1=low,2=medium,3=high,4=critical).",
            min=0,
            max=4,
        ),
    ] = 0,
) -> None:
    """Diff two runs' findings: show NEW (new or regressed), RESOLVED (fixes), and severity changes."""
    from agentsploit.modules.diff import diff_findings, load_session_findings, severity_int

    try:
        old_findings = load_session_findings(old, engagement_dir)
        new_findings = load_session_findings(new, engagement_dir)
    except (ValueError, OSError, json.JSONDecodeError) as e:
        err_console.print(f"[red]diff failed:[/red] {e}")
        raise typer.Exit(code=2) from e

    result = diff_findings(old_findings, new_findings, old_label=old, new_label=new)

    if out_format == "json":
        payload = json.dumps(result.to_dict(), indent=2)
        if out_path is not None:
            try:
                out_path.write_text(payload, encoding="utf-8")
            except OSError as e:
                err_console.print(f"[red]diff failed:[/red] could not write {out_path}: {e}")
                raise typer.Exit(code=2) from e
            console.print(f"Diff written to [dim]{out_path}[/dim]")
        else:
            console.print_json(payload)
    else:
        _render_diff(result)

    # Regression gate: nonzero exit if anything new or escalated at/above min_severity.
    # severity_int (not bare int) keeps a drifted/non-numeric severity from crashing the gate.
    gated_new = [f for f in result.added if severity_int(f) >= min_severity]
    gated_escalated = [
        c for c in result.severity_changed if c.escalated and c.new_severity >= min_severity
    ]
    raise typer.Exit(code=1 if (gated_new or gated_escalated) else 0)


if __name__ == "__main__":
    app()
