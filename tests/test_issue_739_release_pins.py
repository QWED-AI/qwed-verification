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


def _identity_pattern():
    """The identity SECURITY.md tells a user to require, as cosign reads it
    (RE2: ``$`` is the end of the text, not before a final newline)."""
    found = re.search(r"--certificate-identity-regexp '\^(.+)\$'", _text(ROOT / "SECURITY.md"))
    assert found
    return re.compile(found.group(1))


WORKFLOW = "https://github.com/QWED-AI/qwed-verification/.github/workflows/docker-publish.yml"

NOT_A_RELEASE = {
    "main": WORKFLOW + "@refs/heads/main",
    "a branch named like a tag": WORKFLOW + "@refs/heads/v14.1.0",
    "a pull request": WORKFLOW + "@refs/pull/1/merge",
    "a tag that is not a version": WORKFLOW + "@refs/tags/latest",
    "a version with something after it": WORKFLOW + "@refs/tags/v14.1.0-evil",
    "a version with a path after it": WORKFLOW + "@refs/tags/v14.1.0/x",
    "two parts": WORKFLOW + "@refs/tags/v14.1",
    "no v": WORKFLOW + "@refs/tags/14.1.0",
    "the Go SDK's tag": WORKFLOW + "@refs/tags/sdk-go/v14.1.0",
    "a trailing newline": WORKFLOW + "@refs/tags/v14.1.0" + NL,
    "a trailing space": WORKFLOW + "@refs/tags/v14.1.0 ",
    "fullwidth digits": WORKFLOW + "@refs/tags/v" + chr(0xFF11) + ".0.0",
    "another workflow": WORKFLOW.replace("docker-publish.yml", "ci.yml") + "@refs/tags/v14.1.0",
    "a workflow whose name only ends the same": WORKFLOW.replace("docker-publish.yml", "x-docker-publish.yml")
    + "@refs/tags/v14.1.0",
    "another repository of the organisation": WORKFLOW.replace("qwed-verification/", "qwed-verification-fork/")
    + "@refs/tags/v14.1.0",
    "another owner": WORKFLOW.replace("QWED-AI/", "QWED-AI-evil/") + "@refs/tags/v14.1.0",
    "the owner in lower case": WORKFLOW.replace("QWED-AI", "qwed-ai") + "@refs/tags/v14.1.0",
    "another host that starts the same": WORKFLOW.replace("github.com", "github.com.evil.example") + "@refs/tags/v14.1.0",
    "a host where a dot is any character": WORKFLOW.replace("github.com", "githubXcom") + "@refs/tags/v14.1.0",
    "http": WORKFLOW.replace("https://", "http://") + "@refs/tags/v14.1.0",
    "something before it": "x" + WORKFLOW + "@refs/tags/v14.1.0",
    "the identity inside a longer one": "https://evil.example/?" + WORKFLOW + "@refs/tags/v14.1.0",
    "empty": "",
}


@pytest.mark.parametrize("tag", ["v14.1.0", "v15.0.0", "v0.0.1", "v100.20.3"])
def test_the_documented_identity_is_a_releases(tag):
    assert _identity_pattern().fullmatch(WORKFLOW + "@refs/tags/" + tag)


@pytest.mark.parametrize("identity", NOT_A_RELEASE.values(), ids=NOT_A_RELEASE.keys())
def test_the_documented_identity_is_no_other_build(identity):
    assert _identity_pattern().fullmatch(identity) is None


def test_the_kubernetes_example_says_to_verify_and_pin_the_digest():
    manifest = _text(ROOT / "deploy" / "kubernetes" / "deployment.yaml")

    assert "SECURITY.md" in manifest
    assert "@sha256:<digest>" in manifest
