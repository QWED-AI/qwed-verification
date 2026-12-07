"""The image is signed, and a release's installs are pinned by hash (#739).

Four gaps were left in the release pipeline:

1. The server image was pushed with a stored token and nothing a user could
   check. Each pushed digest is now signed with keyless cosign, and the SBOM
   and the build provenance are attached as attestations.
2. ``pip`` and ``wheel`` in the images were upgraded to whatever was newest.
3. ``build`` and ``twine`` in the PyPI build were installed unpinned.
4. ``go mod verify || true`` could not fail.

These tests read the files; the workflows themselves run on GitHub.
"""

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
DOCKERFILES = [ROOT / "Dockerfile", ROOT / "docker" / "crosshair-sandbox" / "Dockerfile"]
LOCKS = {
    "requirements-image-tools.txt": {"pip", "wheel"},
    "requirements-release-tools.txt": {"build", "twine"},
    "docker/crosshair-sandbox/requirements.txt": {"crosshair-tool"},
}
NL = chr(10)


def _text(path):
    return Path(path).read_text(encoding="utf-8")


def _logical_lines(text):
    """A file's lines with continuations joined and comments dropped."""
    joined = re.sub(r"\\\r?\n", " ", text)
    return [line for line in joined.splitlines() if line.strip() and not line.lstrip().startswith("#")]


# ---------------------------------------------------------------------------
# 2 and 3: every install is by hash
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda path: str(path.relative_to(ROOT)))
def test_every_pip_install_in_an_image_requires_hashes(dockerfile):
    installs = [line for line in _logical_lines(_text(dockerfile)) if "pip install" in line]

    assert installs
    for line in installs:
        assert "--require-hashes" in line, line
        assert " -r " in line, line
        assert "--upgrade" not in line, line


def test_the_pypi_build_installs_its_tools_by_hash_and_leaves_pip_alone():
    workflow = yaml.safe_load(_text(WORKFLOWS / "publish.yml"))
    commands = [
        line.strip()
        for step in workflow["jobs"]["build"]["steps"]
        for line in str(step.get("run", "")).splitlines()
        if "pip install" in line
    ]

    assert commands == ["python -m pip install --require-hashes -r requirements-release-tools.txt"]


def test_the_package_is_built_with_the_backend_from_the_lock():
    """An isolated build downloads its own backend, by version and not by
    hash. The lock has the backend pyproject.toml names, and the build uses
    what is installed."""
    workflow = yaml.safe_load(_text(WORKFLOWS / "publish.yml"))
    builds = [str(step.get("run", "")).strip() for step in workflow["jobs"]["build"]["steps"] if "-m build" in str(step.get("run", ""))]
    backend = re.search(r'requires = \["([^"]+)"\]', _text(ROOT / "pyproject.toml")).group(1)
    name, version = backend.split("==")
    locked = {name: version for name, version, _hashes in _requirements(_text(ROOT / "requirements-release-tools.txt"))}

    assert builds == ["python -m build --no-isolation"]
    assert locked[name] == version


def _requirements(text):
    """Each requirement of a lock file: (name, version, hashes)."""
    found = []
    for line in _logical_lines(text):
        match = re.match(r"([A-Za-z0-9_.-]+)==(\S+)", line.strip())
        assert match, f"not a pinned requirement: {line[:60]}"
        found.append((match.group(1).lower(), match.group(2), re.findall(r"--hash=sha256:([0-9a-f]{64})\b", line)))
    return found


@pytest.mark.parametrize("lock, named", LOCKS.items())
def test_a_lock_file_pins_every_requirement_by_version_and_hash(lock, named):
    requirements = _requirements(_text(ROOT / lock))
    names = [name for name, _version, _hashes in requirements]

    assert named <= set(names)
    assert len(names) == len(set(names)), "one pin for each package"
    for name, version, hashes in requirements:
        assert hashes, f"{name}=={version} has no hash"
        assert "*" not in version


@pytest.mark.parametrize(
    "line",
    [
        "pip>=25.0", "pip", "pip==26.3", "pip==26.*  --hash=sha256:" + "a" * 64, "pip @ https://example.com/pip.whl",
        "-e .", "git+https://github.com/pypa/pip", "pip==26.3 --hash=sha256:" + "a" * 63,
        "pip==26.3 --hash=md5:" + "a" * 32,
    ],
)
def test_the_reader_refuses_a_requirement_that_is_not_pinned_by_hash(line):
    try:
        requirements = _requirements(line + NL)
    except AssertionError:
        return
    assert all(not hashes or "*" in version for _name, version, hashes in requirements)


def test_the_image_tools_meet_the_versions_the_cves_need():
    versions = {name: version for name, version, _hashes in _requirements(_text(ROOT / "requirements-image-tools.txt"))}

    assert tuple(int(part) for part in versions["pip"].split(".")[:2]) >= (25, 0)
    assert tuple(int(part) for part in versions["wheel"].split(".")[:3]) >= (0, 46, 2)


def test_the_sandbox_lock_has_the_version_its_image_tag_names():
    from qwed_new.core.symbolic_verifier import DEFAULT_CROSSHAIR_IMAGE

    versions = {name: version for name, version, _hashes in _requirements(_text(ROOT / "docker/crosshair-sandbox/requirements.txt"))}

    assert DEFAULT_CROSSHAIR_IMAGE.endswith(":" + versions["crosshair-tool"])


# ---------------------------------------------------------------------------
# 4: a check that can fail
# ---------------------------------------------------------------------------

def test_no_verification_step_of_a_release_is_made_unable_to_fail():
    for name in ("publish.yml", "publish-sdks.yml", "docker-publish.yml", "eval.yml", "eval-gate.yml"):
        for line in _text(WORKFLOWS / name).splitlines():
            if re.search(r"\b(verify|check)\b", line) and not line.lstrip().startswith("#"):
                assert not re.search(r"\|\|\s*(true|:)\s*$", line), f"{name}: {line.strip()}"


# ---------------------------------------------------------------------------
# 1: the image is signed
# ---------------------------------------------------------------------------

def _publish_job():
    return yaml.safe_load(_text(WORKFLOWS / "docker-publish.yml"))["jobs"]["build-and-push"]


def test_the_image_job_can_sign_and_nothing_more():
    assert _publish_job()["permissions"] == {"contents": "read", "id-token": "write", "attestations": "write"}


def test_the_pushed_digest_is_signed_and_its_sbom_and_provenance_attested():
    steps = _publish_job()["steps"]
    names = [step.get("name") for step in steps]
    by_name = {step.get("name"): step for step in steps}
    digest = "${{ steps.build.outputs.digest }}"

    order = ["Build and push Docker image", "Generate SBOM", "Install cosign", "Sign the image", "Attest the SBOM",
             "Attest the build provenance"]
    assert [name for name in names if name in order] == order

    # What is signed is the digest that was pushed, never a tag.
    for name in ("Sign the image", "Attest the SBOM"):
        assert by_name[name]["env"]["IMAGE"].endswith("@" + digest)
    assert by_name["Sign the image"]["run"] == 'cosign sign --yes "$IMAGE"'
    assert by_name["Attest the SBOM"]["run"] == 'cosign attest --yes --type spdxjson --predicate sbom.spdx.json "$IMAGE"'
    provenance = by_name["Attest the build provenance"]["with"]
    assert provenance["subject-digest"] == digest
    assert provenance["push-to-registry"] is True
    # No step after the push is allowed to fail quietly, except the scan.
    quiet = [step.get("name") for step in steps if step.get("continue-on-error")]
    assert quiet == ["Run Docker Scout vulnerability scan"]


def test_every_action_of_the_image_job_is_pinned_by_commit():
    for step in _publish_job()["steps"]:
        if "uses" in step:
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", step["uses"]), step["uses"]


SIGNING_STEPS = ["Install cosign", "Sign the image", "Attest the SBOM", "Attest the build provenance"]


def test_a_manual_run_on_a_tag_signs_nothing():
    """It skips the eval gate, and its certificate would read as the
    release's: same workflow, same tag."""
    by_name = {step.get("name"): step for step in _publish_job()["steps"]}
    condition = "${{ github.event_name != 'workflow_dispatch' || !startsWith(github.ref, 'refs/tags/') }}"

    for name in SIGNING_STEPS:
        assert by_name[name]["if"] == condition, name


def test_a_manual_run_on_a_tag_does_not_replace_a_releases_image():
    """It builds the commit the release built. Under the same sha- tag its
    unsigned image would take the place of the release's signed one."""
    meta = next(step for step in _publish_job()["steps"] if step.get("id") == "meta")
    tags = [line.strip() for line in meta["with"]["tags"].splitlines() if line.strip().startswith("type=sha")]
    manual_on_a_tag = "github.event_name == 'workflow_dispatch' && startsWith(github.ref, 'refs/tags/')"

    assert tags == [
        "type=sha,prefix=sha-,enable=${{ !(" + manual_on_a_tag + ") }}",
        "type=sha,prefix=manual-sha-,enable=${{ " + manual_on_a_tag + " }}",
    ]


def _documented_check():
    """The cosign command SECURITY.md gives, as its options."""
    text = _text(ROOT / "SECURITY.md")
    block = text[text.index("cosign verify"):]
    block = block[:block.index("```")]
    return re.sub(r"\\\r?\n", " ", block)


WORKFLOW = "https://github.com/QWED-AI/qwed-verification/.github/workflows/docker-publish.yml"


def _identity_for(version):
    """The identity the documented command requires for ``version``: an
    exact text, which cosign compares whole."""
    found = re.search(r'--certificate-identity "([^"]+)"', _documented_check())
    assert found
    return found.group(1).replace("$VERSION", version)


def test_the_documented_check_requires_the_exact_identity_the_trigger_and_the_issuer():
    check = _documented_check()

    assert "--certificate-identity-regexp" not in check, "a pattern that fits any version lets an older image verify"
    assert _identity_for("14.1.0") == WORKFLOW + "@refs/tags/v14.1.0"
    assert "--certificate-github-workflow-trigger release" in check
    assert "--certificate-oidc-issuer https://token.actions.githubusercontent.com" in check
    assert 'docker.io/qwedai/qwed-verification:$VERSION' in check, "the tag checked is the version in the identity"


NOT_THIS_RELEASE = {
    "an older release": WORKFLOW + "@refs/tags/v14.0.1",
    "a newer release": WORKFLOW + "@refs/tags/v14.1.1",
    "the next major": WORKFLOW + "@refs/tags/v15.1.0",
    "a version that only starts the same": WORKFLOW + "@refs/tags/v14.1.01",
    "a version that only ends the same": WORKFLOW + "@refs/tags/v114.1.0",
    "main": WORKFLOW + "@refs/heads/main",
    "a branch named like the tag": WORKFLOW + "@refs/heads/v14.1.0",
    "a pull request": WORKFLOW + "@refs/pull/1/merge",
    "a version with something after it": WORKFLOW + "@refs/tags/v14.1.0-evil",
    "a version with a path after it": WORKFLOW + "@refs/tags/v14.1.0/x",
    "no v": WORKFLOW + "@refs/tags/14.1.0",
    "the Go SDK's tag": WORKFLOW + "@refs/tags/sdk-go/v14.1.0",
    "a trailing newline": WORKFLOW + "@refs/tags/v14.1.0" + NL,
    "a trailing space": WORKFLOW + "@refs/tags/v14.1.0 ",
    "fullwidth digits": WORKFLOW + "@refs/tags/v" + chr(0xFF11) + chr(0xFF14) + ".1.0",
    "another workflow": WORKFLOW.replace("docker-publish.yml", "ci.yml") + "@refs/tags/v14.1.0",
    "a workflow whose name only ends the same": WORKFLOW.replace("docker-publish.yml", "x-docker-publish.yml")
    + "@refs/tags/v14.1.0",
    "another repository of the organisation": WORKFLOW.replace("qwed-verification/", "qwed-verification-fork/")
    + "@refs/tags/v14.1.0",
    "another owner": WORKFLOW.replace("QWED-AI/", "QWED-AI-evil/") + "@refs/tags/v14.1.0",
    "the owner in lower case": WORKFLOW.replace("QWED-AI", "qwed-ai") + "@refs/tags/v14.1.0",
    "another host that starts the same": WORKFLOW.replace("github.com", "github.com.evil.example") + "@refs/tags/v14.1.0",
    "http": WORKFLOW.replace("https://", "http://") + "@refs/tags/v14.1.0",
    "something before it": "x" + WORKFLOW + "@refs/tags/v14.1.0",
    "empty": "",
}


@pytest.mark.parametrize("identity", NOT_THIS_RELEASE.values(), ids=NOT_THIS_RELEASE.keys())
def test_the_documented_identity_is_no_other_build_and_no_other_version(identity):
    assert identity != _identity_for("14.1.0")


@pytest.mark.parametrize("version", ["14.1.0", "15.0.0", "0.0.1"])
def test_the_identity_of_a_version_is_the_tag_its_release_runs_on(version):
    """A release's tag is v and its version (docker-publish.yml reads the
    version from it with type=semver), and the workflow runs on that tag."""
    assert _identity_for(version) == WORKFLOW + "@refs/tags/v" + version


def test_the_kubernetes_example_says_to_verify_and_pin_the_digest():
    manifest = _text(ROOT / "deploy" / "kubernetes" / "deployment.yaml")

    assert "SECURITY.md" in manifest
    assert "@sha256:<digest>" in manifest
