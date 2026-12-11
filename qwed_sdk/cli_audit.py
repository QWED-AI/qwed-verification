"""``qwed audit``: checks of an audit trail an auditor can run offline (#578).

Its own module: qwed_sdk/cli.py is near QWED Security's scan size limit.
"""

import csv
import json
from typing import Any, NoReturn, Optional

import click


@click.group()
def audit():
    """Check an audit trail against a kept checkpoint."""


@audit.command(name="check-checkpoint")
@click.argument("checkpoint_file", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--export", "export_file", required=True, type=click.Path(exists=True, dir_okay=False),
    help="CSV from GET /audit/export covering every entry up to the checkpoint's head.",
)
@click.option("--jwks-file", default=None, type=click.Path(exists=True, dir_okay=False),
              help="JWKS file whose keys verify the checkpoint.")
@click.option("--server", default=None, help="QWED server URL whose /.well-known/jwks.json verifies it.")
@click.option("--issuer", default=None, help="The issuer the checkpoint must name. Default: did:qwed:node:local.")
def check_checkpoint(
    checkpoint_file: str, export_file: str, jwks_file: Optional[str], server: Optional[str], issuer: Optional[str],
):
    """Check that an export of the trail still holds a checkpoint.

    CHECKPOINT_FILE is what GET /audit/checkpoint returned (its JSON, or the
    token alone). The checkpoint is verified at its issued_at, so a kept one
    that has expired still checks; then the export must hold its head entry,
    unchanged, and exactly its number of chained entries up to it. Removing
    the newest entries leaves a chain that verifies; this shows they are gone.
    """
    from qwed_sdk.attestation import DEFAULT_ISSUER, AttestationError, checkpoint_holds, verify_checkpoint

    if bool(jwks_file) == bool(server):
        raise click.UsageError("pass --jwks-file or --server, one of them")
    token, issued_at = _read_checkpoint(checkpoint_file)
    jwks = _keys(jwks_file, server)
    if token is None or jwks is None:
        _answer(False, "checkpoint_unreadable" if token is None else "keys_unavailable")
    try:
        claims = verify_checkpoint(
            token, jwks, issuer=DEFAULT_ISSUER if issuer is None else issuer, at=issued_at,
        )
    except AttestationError:
        _answer(False, "checkpoint_invalid")
    try:
        with open(export_file, encoding="utf-8", newline="") as handle:
            reason = checkpoint_holds(claims, csv.DictReader(handle))
    except (OSError, UnicodeDecodeError, csv.Error):
        _answer(False, "export_unreadable")
    _answer(reason is None, reason)


def _read_checkpoint(path: str) -> tuple[Optional[str], Any]:
    """The token and its issued_at from what GET /audit/checkpoint returned,
    or the token alone (issued_at None, so it is checked now)."""
    try:
        with open(path, encoding="utf-8") as handle:
            text = handle.read().strip()
    except (OSError, UnicodeDecodeError):
        return None, None
    if not text.startswith("{"):
        return (text or None), None
    try:
        body = json.loads(text)
    except (ValueError, RecursionError):
        return None, None
    token = body.get("checkpoint") if isinstance(body, dict) else None
    return (token if isinstance(token, str) and token else None), body.get("issued_at") if token else None


def _keys(jwks_file: Optional[str], server: Optional[str]) -> Any:
    import httpx

    from qwed_sdk.attestation import JWKS_PATH, key_fetch_refusal

    try:
        if jwks_file:
            with open(jwks_file, encoding="utf-8") as handle:
                return json.load(handle)
        if key_fetch_refusal(server) is not None:
            return None
        response = httpx.get(f"{server.rstrip('/')}{JWKS_PATH}", timeout=10.0)
        response.raise_for_status()
        return response.json()
    except (OSError, ValueError, RecursionError, httpx.HTTPError, httpx.InvalidURL):
        return None


def _answer(holds: bool, reason: Optional[str]) -> NoReturn:
    click.echo(json.dumps({"holds": holds, "reason": reason}, indent=2))
    raise SystemExit(0 if holds else 1)
