"""``qwed audit``: checks of an audit trail an auditor can run offline (#578).

Its own module: qwed_sdk/cli.py is near QWED Security's scan size limit.
"""

import csv
import json
import os
from typing import Any, NoReturn, Optional

import click


# Why GET /audit/checkpoint gave no checkpoint: the server's reasons, and
# none other is echoed.
_REFUSALS = frozenset({"audit_trail_does_not_verify", "no_chained_entries"})


@click.group()
def audit():
    """Keep checkpoints of an audit trail, and check the trail against them."""


@audit.command(name="checkpoint")
@click.option("--server", required=True, help="QWED server URL.")
@click.option("--token", required=True, envvar="QWED_ACCESS_TOKEN",
              help="An admin's access token (or set QWED_ACCESS_TOKEN).")
@click.option("--output", "output_file", required=True, type=click.Path(dir_okay=False),
              help="File to write the checkpoint to. It must not exist: a kept checkpoint is not overwritten.")
def fetch_checkpoint(server: str, token: str, output_file: str):
    """Get a signed checkpoint of the organisation's audit trail and save it.

    Keep the file outside the server's database: removing the newest entries
    leaves a chain that still verifies, and only a kept checkpoint shows they
    are gone. Check it later with ``qwed audit check-checkpoint``. The token
    is sent only over https, or plain http to this machine.
    """
    import httpx

    from qwed_sdk.attestation import direct_if_local, key_fetch_refusal

    if key_fetch_refusal(server) is not None:
        _fail("server_not_https")
    try:
        response = httpx.get(
            f"{server.rstrip('/')}/audit/checkpoint", headers={"Authorization": f"Bearer {token}"}, timeout=30.0,
            **direct_if_local(server),
        )
    except (httpx.HTTPError, httpx.InvalidURL):
        _fail("server_unavailable")
    body = _json_of(response)
    if response.status_code in (401, 403):
        _fail("not_authorized")
    if response.status_code == 409:
        detail = body.get("detail") if isinstance(body, dict) else None
        _fail(detail if isinstance(detail, str) and detail in _REFUSALS else "checkpoint_refused")
    checkpoint = body.get("checkpoint") if isinstance(body, dict) and response.status_code == 200 else None
    if not isinstance(checkpoint, str) or not checkpoint:
        _fail("no_checkpoint_returned")
    _save(output_file, body)
    click.echo(json.dumps({"saved": output_file, "head": body.get("head"), "entries": body.get("entries"),
                           "issued_at": body.get("issued_at")}, indent=2))


def _save(output_file: str, body: Any) -> None:
    """Write ``body`` to a new file; a file this command created but could
    not finish is removed, so the next attempt is not refused as existing."""
    try:
        handle = open(output_file, "x", encoding="utf-8")
    except FileExistsError:
        _fail("output_exists")
    except OSError:
        _fail("output_unwritable")
    try:
        with handle:
            json.dump(body, handle, indent=2)
    except OSError:
        os.remove(output_file)
        _fail("output_unwritable")


def _json_of(response: Any) -> Any:
    try:
        return response.json()
    except (ValueError, RecursionError):
        return None


def _fail(reason: str) -> NoReturn:
    click.echo(json.dumps({"saved": None, "error": reason}, indent=2))
    raise SystemExit(1)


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

    from qwed_sdk.attestation import JWKS_PATH, direct_if_local, key_fetch_refusal

    try:
        if jwks_file:
            with open(jwks_file, encoding="utf-8") as handle:
                return json.load(handle)
        if key_fetch_refusal(server) is not None:
            return None
        response = httpx.get(f"{server.rstrip('/')}{JWKS_PATH}", timeout=10.0, **direct_if_local(server))
        response.raise_for_status()
        return response.json()
    except (OSError, ValueError, RecursionError, httpx.HTTPError, httpx.InvalidURL):
        return None


def _answer(holds: bool, reason: Optional[str]) -> NoReturn:
    click.echo(json.dumps({"holds": holds, "reason": reason}, indent=2))
    raise SystemExit(0 if holds else 1)
