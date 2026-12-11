"""#578, gap 5: a signed checkpoint of an audit chain head.

The chain detected an edited, reordered or removed entry between the ones
that remain, but not the removal of the newest ones: the shorter chain still
verified. Now ``GET /audit/checkpoint`` signs the head (its id and hash) and
the number of chained entries up to it, for the operator to keep outside the
database; ``POST /audit/checkpoint/check``, the Python SDK and
``qwed audit check-checkpoint`` say whether the trail still holds it.
"""

import csv
import io
import json
import types
from unittest.mock import patch

import pytest
from click.testing import CliRunner
from sqlalchemy import delete, update

from qwed_new.core import attestation as attestation_module
from qwed_new.core import audit_checkpoint
from qwed_new.core.attestation import create_verification_attestation, get_attestation_service
from qwed_new.core.models import VerificationLog
from qwed_sdk.attestation import (
    ENTRIES_CHANGED,
    EXPORT_INCONSISTENT,
    HEAD_MISSING,
    AttestationError,
    checkpoint_holds,
    verify_checkpoint,
)
from tests.test_issue_578_engine_versions import _append, _owner, _rows, client  # noqa: F401


def _issue(client):  # noqa: F811
    return client.get("/audit/checkpoint", headers=_owner())


def _check(client, checkpoint, **body):  # noqa: F811
    return client.post("/audit/checkpoint/check", headers=_owner(), json={"checkpoint": checkpoint, **body}).json()


def _remove(engine, *row_ids):
    with engine.begin() as connection:
        connection.execute(delete(VerificationLog).where(VerificationLog.id.in_(row_ids)))


def _jwks():
    keys = get_attestation_service().get_issuer_info()["public_keys"]
    return {"keys": [{**key, "alg": "ES256", "use": "sig"} for key in keys]}


def _export(client):  # noqa: F811
    return list(csv.DictReader(io.StringIO(client.get("/audit/export", headers=_owner()).text)))


# ---------------------------------------------------------------- issuing

def test_a_checkpoint_signs_the_head_and_the_count(client, isolated_audit_chain):  # noqa: F811
    for query in ("a", "b", "c"):
        _append(query)
    rows = _rows(isolated_audit_chain)

    answer = _issue(client).json()

    claims = verify_checkpoint(answer["checkpoint"], _jwks(), audience="org:1")["qwed"]
    assert claims["head"] == {"id": rows[-1].id, "entry_hash": rows[-1].entry_hash}
    assert claims["entries"] == 3
    assert answer["head"] == {"id": str(rows[-1].id), "entry_hash": rows[-1].entry_hash}
    assert (answer["entries"], answer["audience"]) == (3, "org:1")


def test_a_trail_with_no_entry_gets_no_checkpoint(client, isolated_audit_chain):  # noqa: F811
    response = _issue(client)

    assert (response.status_code, response.json()["detail"]) == (409, audit_checkpoint.NO_CHAINED_ENTRIES)


def test_a_trail_that_does_not_verify_gets_no_checkpoint(client, isolated_audit_chain):  # noqa: F811
    _append("a")
    _append("b")
    first = _rows(isolated_audit_chain)[0]
    with isolated_audit_chain.begin() as connection:
        connection.execute(update(VerificationLog).where(VerificationLog.id == first.id).values(query="edited"))

    response = _issue(client)

    assert (response.status_code, response.json()["detail"]) == (409, audit_checkpoint.TRAIL_DOES_NOT_VERIFY)


# ---------------------------------------------------------------- checking on the server

def test_a_fresh_checkpoint_holds_and_still_does_after_more_entries(client, isolated_audit_chain):  # noqa: F811
    _append("a")
    _append("b")
    checkpoint = _issue(client).json()["checkpoint"]

    assert _check(client, checkpoint) == {"holds": True, "reason": None, "trail_verifies": True}
    _append("c")
    assert _check(client, checkpoint)["holds"] is True


def test_removing_the_newest_entries_is_caught(client, isolated_audit_chain):  # noqa: F811
    # The case the chain alone cannot see: what is left still verifies.
    for query in ("a", "b", "c"):
        _append(query)
    checkpoint = _issue(client).json()["checkpoint"]
    rows = _rows(isolated_audit_chain)

    _remove(isolated_audit_chain, rows[-1].id, rows[-2].id)

    assert _check(client, checkpoint) == {"holds": False, "reason": audit_checkpoint.HEAD_MISSING, "trail_verifies": True}


def test_removing_an_earlier_entry_is_caught(client, isolated_audit_chain):  # noqa: F811
    for query in ("a", "b", "c"):
        _append(query)
    checkpoint = _issue(client).json()["checkpoint"]

    _remove(isolated_audit_chain, _rows(isolated_audit_chain)[0].id)

    assert _check(client, checkpoint)["reason"] == audit_checkpoint.ENTRIES_CHANGED


def test_changing_the_head_is_caught(client, isolated_audit_chain):  # noqa: F811
    _append("a")
    checkpoint = _issue(client).json()["checkpoint"]
    (row,) = _rows(isolated_audit_chain)
    with isolated_audit_chain.begin() as connection:
        connection.execute(update(VerificationLog).where(VerificationLog.id == row.id).values(entry_hash="0" * 64))

    assert _check(client, checkpoint)["reason"] == audit_checkpoint.HEAD_MISSING


def test_another_organisations_checkpoint_does_not_hold_here(client, isolated_audit_chain):  # noqa: F811
    from qwed_new.core import audit_logger

    audit_logger.get_audit_logger().log_verification(2, None, "q", {"status": "VERIFIED"}, True, "MATH")
    theirs = audit_checkpoint.issue_checkpoint(2)["checkpoint"]

    assert _check(client, theirs)["reason"] == audit_checkpoint.ANOTHER_ORGANISATION


def _old_checkpoint(client, issued):  # noqa: F811
    clock = types.SimpleNamespace(time=lambda: float(issued))
    with patch.object(attestation_module, "time", clock):
        return _issue(client).json()


def test_a_kept_checkpoint_is_checked_at_its_issued_at(client, isolated_audit_chain):  # noqa: F811
    import time

    _append("a")
    old = _old_checkpoint(client, int(time.time()) - 3 * 86_400)

    assert _check(client, old["checkpoint"])["reason"] == audit_checkpoint.CHECKPOINT_INVALID
    assert _check(client, old["checkpoint"], at=old["issued_at"])["holds"] is True


@pytest.mark.parametrize("checkpoint", ["", "not.a.token", "a" * 9000], ids=["empty", "not a token", "too long"])
def test_something_else_is_not_a_checkpoint(client, isolated_audit_chain, checkpoint):  # noqa: F811
    _append("a")

    assert _check(client, checkpoint)["reason"] == audit_checkpoint.CHECKPOINT_INVALID


def test_a_verdicts_token_is_not_a_checkpoint(client, isolated_audit_chain):  # noqa: F811
    _append("a")
    verdict = create_verification_attestation(
        status="VERIFIED", verified=True, engine="math", query="q", proof_hash="sha256:" + "e" * 64,
    ).token

    assert _check(client, verdict)["reason"] == audit_checkpoint.CHECKPOINT_INVALID


@pytest.mark.parametrize("at", [True, "1700000000", [1]], ids=["a bool", "a string", "a list"])
def test_the_time_must_be_a_number(client, isolated_audit_chain, at):  # noqa: F811
    _append("a")
    checkpoint = _issue(client).json()["checkpoint"]

    response = client.post("/audit/checkpoint/check", headers=_owner(), json={"checkpoint": checkpoint, "at": at})

    assert response.status_code == 422


# ---------------------------------------------------------------- the SDK and the CLI, offline

def test_an_export_holds_the_checkpoint_until_the_newest_rows_go(client, isolated_audit_chain):  # noqa: F811
    for query in ("a", "b", "c"):
        _append(query)
    claims = verify_checkpoint(_issue(client).json()["checkpoint"], _jwks())

    assert checkpoint_holds(claims, _export(client)) is None
    rows = _rows(isolated_audit_chain)
    _remove(isolated_audit_chain, rows[-1].id)
    assert checkpoint_holds(claims, _export(client)) == HEAD_MISSING


def test_an_export_missing_an_earlier_row_does_not_hold(client, isolated_audit_chain):  # noqa: F811
    for query in ("a", "b", "c"):
        _append(query)
    claims = verify_checkpoint(_issue(client).json()["checkpoint"], _jwks())
    export = [row for row in _export(client) if row["Query"] != "a"]

    assert checkpoint_holds(claims, export) == ENTRIES_CHANGED


def test_the_sdk_refuses_other_tokens_as_checkpoints(client, isolated_audit_chain):  # noqa: F811
    _append("a")
    verdict = create_verification_attestation(
        status="VERIFIED", verified=True, engine="math", query="q", proof_hash="sha256:" + "e" * 64,
    ).token
    checkpoint = _issue(client).json()["checkpoint"]
    jwks = _jwks()
    proof_ref = "sha256:" + "e" * 64
    from qwed_sdk import verify_attestation

    with pytest.raises(AttestationError):
        verify_checkpoint(verdict, jwks)
    with pytest.raises(AttestationError):
        verify_checkpoint(checkpoint, jwks, audience="org:2")
    with pytest.raises(AttestationError):
        verify_attestation(checkpoint, jwks, proof_ref=proof_ref)


def _cli(tmp_path, checkpoint_body, export_rows, *extra):
    from qwed_sdk.cli import cli

    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_text(json.dumps(checkpoint_body), encoding="utf-8")
    export = tmp_path / "export.csv"
    with export.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(export_rows[0]) if export_rows else ["ID"])
        writer.writeheader()
        writer.writerows(export_rows)
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps(_jwks()), encoding="utf-8")
    result = CliRunner().invoke(cli, [
        "audit", "check-checkpoint", str(checkpoint), "--export", str(export), "--jwks-file", str(jwks), *extra,
    ])
    return result.exit_code, json.loads(result.output)


def test_the_cli_checks_a_kept_checkpoint_against_an_export(client, isolated_audit_chain, tmp_path):  # noqa: F811
    import time

    for query in ("a", "b"):
        _append(query)
    old = _old_checkpoint(client, int(time.time()) - 3 * 86_400)

    assert _cli(tmp_path, old, _export(client)) == (0, {"holds": True, "reason": None})
    _remove(isolated_audit_chain, _rows(isolated_audit_chain)[-1].id)
    assert _cli(tmp_path, old, _export(client)) == (1, {"holds": False, "reason": HEAD_MISSING})
    assert _cli(tmp_path, {**old, "issued_at": "yesterday"}, _export(client)) == (
        1, {"holds": False, "reason": "checkpoint_invalid"},
    )
    assert _cli(tmp_path, {"no": "token"}, _export(client)) == (1, {"holds": False, "reason": "checkpoint_unreadable"})


def test_the_cli_takes_one_source_of_keys(tmp_path):
    from qwed_sdk.cli import cli

    checkpoint = tmp_path / "c.json"
    checkpoint.write_text("{}", encoding="utf-8")
    result = CliRunner().invoke(cli, ["audit", "check-checkpoint", str(checkpoint), "--export", str(checkpoint)])

    assert result.exit_code == 2


# ---------------------------------------------------------------- round 2 (bots)

def test_a_row_the_logger_cannot_read_back_refuses_issuing_and_fails_the_trail(client, isolated_audit_chain):  # noqa: F811
    # CodeRabbit, CodeAnt: verify_audit_trail raises SecurityError for it,
    # which escaped as a 500.
    _append("a")
    _append("b")
    checkpoint = _issue(client).json()["checkpoint"]
    first = _rows(isolated_audit_chain)[0]
    with isolated_audit_chain.begin() as connection:
        connection.execute(update(VerificationLog).where(VerificationLog.id == first.id).values(result="{"))

    response = _issue(client)
    check = _check(client, checkpoint)

    assert (response.status_code, response.json()["detail"]) == (409, audit_checkpoint.TRAIL_DOES_NOT_VERIFY)
    assert check["trail_verifies"] is False


def test_entries_that_predate_the_chain_are_not_counted(client, isolated_audit_chain):  # noqa: F811
    from sqlmodel import Session

    with Session(isolated_audit_chain) as session:
        session.add(VerificationLog(organization_id=1, query="legacy", result="{}", is_verified=True, domain="MATH"))
        session.commit()
    _append("a")
    _append("b")

    answer = _issue(client).json()

    assert answer["entries"] == 2
    assert _check(client, answer["checkpoint"]) == {"holds": True, "reason": None, "trail_verifies": True}


def test_a_repeated_row_counts_once_and_cannot_stand_in_for_a_missing_one(client, isolated_audit_chain):  # noqa: F811
    # Gitar, CodeRabbit.
    for query in ("a", "b", "c"):
        _append(query)
    claims = verify_checkpoint(_issue(client).json()["checkpoint"], _jwks())
    export = _export(client)
    first = next(row for row in export if row["Query"] == "a")
    second = next(row for row in export if row["Query"] == "b")

    assert checkpoint_holds(claims, export + export) is None
    assert checkpoint_holds(claims, [row for row in export if row is not first] + [second]) == ENTRIES_CHANGED
    assert checkpoint_holds(claims, export + [{**first, "Entry Hash": "0" * 64}]) == EXPORT_INCONSISTENT
    assert checkpoint_holds(claims, export + [{**first, "Chain Status": "Legacy"}]) == EXPORT_INCONSISTENT


@pytest.mark.parametrize("row_id", ["9" * 5000, "1" * 20, "\uff11", "-1", "1.0", ""],
                         ids=["5000 digits", "20 digits", "fullwidth", "negative", "decimal", "empty"])
def test_a_row_id_that_is_not_an_entrys_is_skipped(client, isolated_audit_chain, row_id):  # noqa: F811
    _append("a")
    claims = verify_checkpoint(_issue(client).json()["checkpoint"], _jwks())

    assert checkpoint_holds(claims, _export(client) + [{"ID": row_id, "Chain Status": "Chained"}]) is None


def test_the_cli_reads_the_servers_keys_and_a_bare_token(client, isolated_audit_chain, tmp_path, monkeypatch):  # noqa: F811
    import httpx

    from qwed_sdk.cli import cli

    _append("a")
    answer = _issue(client).json()
    token_file = tmp_path / "checkpoint.jwt"
    token_file.write_text(answer["checkpoint"], encoding="utf-8")
    export = tmp_path / "export.csv"
    export.write_text(client.get("/audit/export", headers=_owner()).text, encoding="utf-8")
    monkeypatch.setattr(httpx, "get", lambda url, **kwargs: client.get(httpx.URL(url).path))

    def run(*args):
        result = CliRunner().invoke(cli, ["audit", "check-checkpoint", str(token_file), "--export", str(export), *args])
        return result.exit_code, json.loads(result.output)

    assert run("--server", "https://testserver") == (0, {"holds": True, "reason": None})
    # Keys over plain http from another machine are refused, not fetched.
    assert run("--server", "http://qwed.example.com") == (1, {"holds": False, "reason": "keys_unavailable"})


def test_unreadable_files_are_refused_not_raised(client, isolated_audit_chain, tmp_path):  # noqa: F811
    from qwed_sdk.cli import cli

    _append("a")
    answer = _issue(client).json()
    good = tmp_path / "checkpoint.json"
    good.write_text(json.dumps(answer), encoding="utf-8")
    export = tmp_path / "export.csv"
    export.write_text(client.get("/audit/export", headers=_owner()).text, encoding="utf-8")
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps(_jwks()), encoding="utf-8")
    latin = tmp_path / "latin.bin"
    latin.write_bytes(b"\xff\xfe\x00bad")
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")

    def run(checkpoint, export_file, keys):
        result = CliRunner().invoke(cli, [
            "audit", "check-checkpoint", str(checkpoint), "--export", str(export_file), "--jwks-file", str(keys),
        ])
        return result.exit_code, json.loads(result.output)["reason"]

    assert run(latin, export, jwks) == (1, "checkpoint_unreadable")
    assert run(broken, export, jwks) == (1, "checkpoint_unreadable")
    assert run(good, export, broken) == (1, "keys_unavailable")
    assert run(good, latin, jwks) == (1, "export_unreadable")


def test_a_signed_checkpoint_of_another_shape_is_invalid(client, isolated_audit_chain):  # noqa: F811
    import time

    from qwed_new.core.attestation_formats import CHECKPOINT_TOKEN_TYPE

    _append("a")
    now = int(time.time())
    payload = {
        "iss": get_attestation_service().issuer_did, "sub": "a" * 64, "iat": now, "exp": now + 3600, "jti": "x",
        "qwed": {"version": "1.0", "audience": "org:1", "head": {"id": "1", "entry_hash": "a" * 64}, "entries": 1},
    }
    token, _header = get_attestation_service()._sign(payload, CHECKPOINT_TOKEN_TYPE)

    jwks = _jwks()

    assert _check(client, token)["reason"] == audit_checkpoint.CHECKPOINT_INVALID
    with pytest.raises(AttestationError):
        verify_checkpoint(token, jwks)


@pytest.mark.parametrize("values", [
    {"audience": "org:01"}, {"audience": "org:\uff11"}, {"audience": ""},
    {"head_id": 0}, {"head_id": True}, {"head_id": "1"}, {"entries": 0}, {"entries": 1.0},
    {"head_hash": "A" * 64}, {"head_hash": "a" * 63}, {"head_hash": "a" * 65}, {"head_hash": "a" * 64 + "\n"},
], ids=lambda values: repr(values)[:30])
def test_the_service_signs_no_checkpoint_of_another_shape(values):
    arguments = {"audience": "org:1", "head_id": 1, "head_hash": "a" * 64, "entries": 1, **values}
    service = get_attestation_service()

    with pytest.raises(ValueError):
        service.create_checkpoint_attestation(**arguments)



# ---------------------------------------------------------------- round 3: qwed audit checkpoint

def _fetch(client, monkeypatch, tmp_path, *, token="owner", server="https://testserver", output=None, get=None):  # noqa: F811
    import httpx

    from qwed_sdk.cli import cli

    headers = _owner()

    def through_the_app(url, headers=None, **kwargs):
        sent = {"Authorization": headers["Authorization"]} if headers else {}
        return client.get(httpx.URL(url).path, headers=sent)

    monkeypatch.setattr(httpx, "get", get or through_the_app)
    bearer = headers["Authorization"].removeprefix("Bearer ") if token == "owner" else token
    output = output or tmp_path / "checkpoint.json"
    result = CliRunner().invoke(cli, ["audit", "checkpoint", "--server", server, "--token", bearer, "--output", str(output)])
    return result.exit_code, json.loads(result.output), output


def test_the_cli_saves_a_checkpoint_that_check_checkpoint_reads(client, isolated_audit_chain, tmp_path, monkeypatch):  # noqa: F811
    from qwed_sdk.cli import cli

    _append("a")
    _append("b")
    code, answer, output = _fetch(client, monkeypatch, tmp_path)

    assert (code, answer["entries"]) == (0, 2)
    export = tmp_path / "export.csv"
    export.write_text(client.get("/audit/export", headers=_owner()).text, encoding="utf-8")
    jwks = tmp_path / "jwks.json"
    jwks.write_text(json.dumps(_jwks()), encoding="utf-8")
    result = CliRunner().invoke(cli, [
        "audit", "check-checkpoint", str(output), "--export", str(export), "--jwks-file", str(jwks),
    ])
    assert (result.exit_code, json.loads(result.output)) == (0, {"holds": True, "reason": None})


def test_the_cli_does_not_overwrite_a_kept_checkpoint(client, isolated_audit_chain, tmp_path, monkeypatch):  # noqa: F811
    _append("a")
    kept = tmp_path / "checkpoint.json"
    kept.write_text("kept", encoding="utf-8")

    assert _fetch(client, monkeypatch, tmp_path, output=kept)[:2] == (1, {"saved": None, "error": "output_exists"})
    assert kept.read_text(encoding="utf-8") == "kept"


@pytest.mark.parametrize(("server", "token", "entries", "reason"), [
    ("http://qwed.example.com", "owner", True, "server_not_https"),
    ("https://testserver", "not-a-token", True, "not_authorized"),
    ("https://testserver", "owner", False, "no_chained_entries"),
], ids=["plain http to another host", "a bad token", "no entries"])
def test_the_cli_saves_nothing_when_refused(client, isolated_audit_chain, tmp_path, monkeypatch, server, token, entries, reason):  # noqa: F811
    if entries:
        _append("a")

    code, answer, output = _fetch(client, monkeypatch, tmp_path, server=server, token=token)

    assert (code, answer) == (1, {"saved": None, "error": reason})
    assert not output.exists()


def _replying(status, content):
    import httpx

    def get(url, **kwargs):
        return httpx.Response(status, content=content, request=httpx.Request("GET", url))

    return get


def _unreachable(url, **kwargs):
    import httpx

    raise httpx.ConnectError("refused")


@pytest.mark.parametrize(("get", "reason"), [
    (_unreachable, "server_unavailable"),
    (_replying(200, b"not json"), "no_checkpoint_returned"),
    (_replying(200, b'{"checkpoint": 5}'), "no_checkpoint_returned"),
    (_replying(500, b'{"checkpoint": "a.b.c"}'), "no_checkpoint_returned"),
    (_replying(409, b'{"detail": "<script>anything the server says</script>"}'), "checkpoint_refused"),
    (_replying(409, b'{"detail": []}'), "checkpoint_refused"),
    (_replying(409, b'{"detail": {}}'), "checkpoint_refused"),
    (_replying(409, b'[]'), "checkpoint_refused"),
], ids=["unreachable", "not json", "not a string", "a 500", "an unknown refusal", "a list detail", "a dict detail",
        "a list body"])
def test_the_cli_saves_nothing_from_a_bad_answer(client, tmp_path, monkeypatch, get, reason):  # noqa: F811
    code, answer, output = _fetch(client, monkeypatch, tmp_path, get=get)

    assert (code, answer) == (1, {"saved": None, "error": reason})
    assert not output.exists()


@pytest.mark.parametrize("at", [True, float("nan"), float("inf"), 10 ** 400, "1700000000", -1],
                         ids=["bool", "nan", "inf", "huge", "string", "negative"])
def test_the_sdk_checks_a_checkpoint_at_a_real_time_only(client, isolated_audit_chain, at):  # noqa: F811
    _append("a")
    checkpoint = _issue(client).json()["checkpoint"]
    jwks = _jwks()

    with pytest.raises(AttestationError):
        verify_checkpoint(checkpoint, jwks, at=at)


def test_the_package_exports_the_checkpoint_checks():
    from qwed_sdk import checkpoint_holds as exported_holds
    from qwed_sdk import verify_checkpoint as exported_verify

    assert exported_verify is verify_checkpoint
    assert exported_holds is checkpoint_holds


def test_the_cli_says_when_it_cannot_write_the_checkpoint(client, isolated_audit_chain, tmp_path, monkeypatch):  # noqa: F811
    _append("a")
    missing = tmp_path / "no-such-directory" / "checkpoint.json"

    assert _fetch(client, monkeypatch, tmp_path, output=missing)[:2] == (1, {"saved": None, "error": "output_unwritable"})


def test_a_checkpoint_the_cli_could_not_finish_writing_is_removed(client, isolated_audit_chain, tmp_path, monkeypatch):  # noqa: F811
    # CodeRabbit: the half-written file made the next attempt output_exists.
    from qwed_sdk import cli_audit

    _append("a")

    def disk_full(*args, **kwargs):
        raise OSError("no space left on device")

    monkeypatch.setattr(cli_audit.json, "dump", disk_full)
    code, answer, output = _fetch(client, monkeypatch, tmp_path)

    assert (code, answer) == (1, {"saved": None, "error": "output_unwritable"})
    assert not output.exists()
