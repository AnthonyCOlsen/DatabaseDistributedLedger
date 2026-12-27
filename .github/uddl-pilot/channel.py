"""Trusted admission and execution for the two-file, synthetic-only channel pilot."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlencode
from urllib.request import Request, urlopen

REPO = "AnthonyCOlsen/DatabaseDistributedLedger"
ACTIVATION = ".github/uddl-pilot/standing-grant.txt"
GRANT = b"authorize=synthetic-channel-v1\nevent=pull_request\nphases=opened,merged\nartifacts=none\n"
REPO_ID = 1428503975
OWNER_ID = 184775404
WORKFLOW = ".github/workflows/approved-synthetic.yml"
POLICY = ".github/uddl-pilot/channel.py"
SUITE = "tests/DeveloperTests/windows-qualification/hosted/"
PINS = {
    "test_windows_channel.py": "f612fe469e8771fd5e340eb8ca883565372d09bea7686d90c0be7e424d0c4915",
    "windows_channel.py": "62fb0c550005335c505598555f6ae1e44154993beb1ac9014d7676ca1bf8bf54",
}


def require(value):
    if not value:
        raise ValueError("outside pilot scope")


def sha(value):
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{40}", value))
    return value


def active_grant(raw, opened, now, requester_id):
    # The activation is installed on protected main under a distinct Owner grant.
    # Require its fixed scope and a bounded, UTC authorization window.
    require(raw.startswith(GRANT))
    tail = raw[len(GRANT):].decode("ascii")
    stamp = r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)"
    require(type(requester_id) is int and requester_id > 0)
    dates = re.fullmatch(f"requester={requester_id}\nstart=" + stamp + "\nend=" + stamp + "\n", tail)
    require(dates)
    start, end = (datetime.fromisoformat(v.replace("Z", "+00:00")) for v in dates.groups())
    created = datetime.fromisoformat(opened.replace("Z", "+00:00"))
    require(start <= created <= now < end and end - start <= timedelta(hours=2))


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args],
                                   stderr=subprocess.DEVNULL, timeout=60)


def object_id(revision, path):
    entry = git("ls-tree", revision, "--", path).decode("ascii").rstrip("\n")
    match = re.fullmatch(r"100644 blob ([0-9a-f]{40})\t" + re.escape(path), entry)
    require(match)
    return match[1]


def api(path, params, token):
    url = "https://api.github.com/repos/" + REPO + "/" + path + "?" + urlencode(params)
    request = Request(url, headers={"Authorization": "Bearer " + token,
                                    "Accept": "application/vnd.github+json"})
    with urlopen(request, timeout=15) as response:
        return json.load(response)


def identity(event, env):
    pr = event["pull_request"]
    phase = event["action"]
    require(env["GITHUB_EVENT_NAME"] == "pull_request" and env["GITHUB_RUN_ATTEMPT"] == "1")
    require(env["GITHUB_REPOSITORY"] == REPO and event["repository"]["id"] == REPO_ID)
    require(event["repository"]["private"] is False and env["RUNNER_ENVIRONMENT"] == "github-hosted")
    require(env["GITHUB_ACTOR_ID"] == str(event["sender"]["id"]))
    require(pr["head"]["repo"]["id"] == pr["base"]["repo"]["id"] == REPO_ID)
    require(pr["base"]["ref"] == "main" and not pr["draft"])
    require(phase in ("opened", "closed"))
    require(pr["user"]["id"] == event["sender"]["id"] == OWNER_ID)
    if phase == "opened":
        require(pr["state"] == "open" and pr["merged"] is False)
    if phase == "closed":
        require(pr["state"] == "closed" and pr["merged"] is True and pr["merged_by"]["id"] == event["sender"]["id"] == OWNER_ID)
    head = sha(pr["head"]["sha"])
    branch = pr["head"]["ref"]
    require(branch.startswith("ci/synthetic/r-"))
    source = sha(branch.removeprefix("ci/synthetic/r-"))
    number = event["number"]
    require(type(number) is int and number > 0 and pr["number"] == number)
    base = sha(pr["base"]["sha"])
    allowed_bases = {source} if phase == "opened" else {source, sha(pr["merge_commit_sha"])}
    require(base in allowed_bases)
    return phase, number, branch, source, head


def validate_run(run, title, branch, head, event, opened=False):
    require(run["event"] == "pull_request" and run["path"] == WORKFLOW and run["display_title"] == title)
    require(run["repository"]["id"] == run["head_repository"]["id"] == REPO_ID)
    require(run["actor"]["id"] == OWNER_ID)
    if opened or event["action"] == "opened":
        require(run["head_branch"] == branch and run["head_sha"] == head)
    else:
        require(run["head_branch"] in (branch, "main"))
        require(run["head_sha"] in (head, sha(event["pull_request"]["merge_commit_sha"])))


def exclusive(event, identity_fields, env, token):
    phase, number, branch, _, _ = identity_fields
    prs = api("pulls", {"head": "AnthonyCOlsen:" + branch, "base": "main",
                        "state": "all", "per_page": 2}, token)
    require(len(prs) == 1 and prs[0]["number"] == number)
    # A duplicate event can get a new run ID. Serialize by PR+phase, and only
    # admit the earliest run number. Fail closed on truncation/API uncertainty.
    run_id = int(env["GITHUB_RUN_ID"])
    current = api(f"actions/runs/{run_id}", {}, token)
    require(current["id"] == run_id and current["run_attempt"] == 1)
    stem = f"Synthetic channel PR {number} "
    head = identity_fields[4]
    title = f"{stem}{phase} {head}"
    validate_run(current, title, branch, head, event)
    opts = {"event": "pull_request", "per_page": 100,
            "created": event["pull_request"]["created_at"][:10] + ".." + current["created_at"][:10]}
    path = f"actions/workflows/{current['workflow_id']}/runs"
    result = api(path, opts, token)
    rows = result["workflow_runs"]
    require(result["total_count"] == len(rows))
    matches = [r["run_number"] for r in rows if r["display_title"].startswith(f"{stem}{phase} ")]
    require(any(r["id"] == run_id for r in rows) and matches and min(matches) == current["run_number"])
    if phase == "closed":
        opened = [r for r in rows if r["display_title"] == f"{stem}opened {head}"]
        require(len(opened) == 1 and opened[0]["conclusion"] == "success" and opened[0]["run_attempt"] == 1)
        prior = opened[0]
        validate_run(prior, f"{stem}opened {head}", branch, head, event, opened=True)
        require(prior["workflow_id"] == current["workflow_id"] and prior["run_number"] < current["run_number"])
        receipt = api(f"actions/runs/{prior['id']}/attempts/1/jobs", {}, token)
        require(receipt["total_count"] == len(receipt["jobs"]) == 1)
        job = receipt["jobs"][0]
        require(job["name"] == "check" and job["conclusion"] == "success" and job["run_id"] == prior["id"])
        finished = datetime.fromisoformat(job["completed_at"].replace("Z", "+00:00"))
        merged_at = datetime.fromisoformat(event["pull_request"]["merged_at"].replace("Z", "+00:00"))
        require(finished < merged_at)
        expected = f"Verify synthetic-channel-v1 opened revision {head}"
        steps = [step for step in job["steps"] if step["name"] == expected]
        require(len(steps) == 1 and steps[0]["conclusion"] == "success")


def request_bytes(source):
    return (f"source={source}\nsuite=synthetic-channel-v1\nphases=opened,merged\n"
            "data=synthetic-only\nartifacts=none\n").encode("ascii")


def verify_merge(revision, source, head):
    parents = git("rev-list", "--parents", "-1", revision).decode().split()
    require(parents == [revision, source, head])
    require(git("rev-parse", revision + "^{tree}") == git("rev-parse", head + "^{tree}"))


def verify_source(source, head, target, policy, merged):
    path = f".github/uddl-test-requests/{source}.txt"
    require(git("rev-list", "--parents", "-1", head).decode().split() == [head, source])
    change = git("diff-tree", "--no-renames", "--no-commit-id", "--name-status", "-r", source, head)
    require(change == f"A\t{path}\n".encode() and
            git("cat-file", "blob", object_id(head, path)) == request_bytes(source))
    if merged:
        verify_merge(target, source, head)
    else:
        require(target == head)
    for name in (POLICY, WORKFLOW, ACTIVATION):
        require(object_id(source, name) == object_id(policy, name) == object_id(target, name))
    blobs = {}
    for name, digest in PINS.items():
        content = git("cat-file", "blob", object_id(target, SUITE + name))
        require(hashlib.sha256(content).hexdigest() == digest)
        blobs[name] = content
    return blobs


def live_main():
    fields = git("ls-remote", "--exit-code", "origin", "refs/heads/main").decode("ascii").split()
    require(len(fields) == 2 and fields[1] == "refs/heads/main")
    return sha(fields[0])


def verify_live_grant(policy, pr):
    current = live_main()
    require(current == policy)
    raw = git("cat-file", "blob", object_id(current, ACTIVATION))
    # Reject a ref change during the read, then sample UTC after the last network call.
    require(live_main() == current)
    active_grant(raw, pr["created_at"], datetime.now(timezone.utc), pr["user"]["id"])


def run_suite(blobs, authorize_launch):
    with tempfile.TemporaryDirectory() as temp:
        for name, content in blobs.items():
            (Path(temp) / name).write_bytes(content)
        # Only the two validated blobs can be imported from this directory.
        entry = "import sys,runpy; sys.path.insert(0,'.'); runpy.run_path('test_windows_channel.py',run_name='__main__')"
        authorize_launch()
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", entry],
                                cwd=temp, capture_output=True, timeout=30, check=True)
        require(result.stdout.strip() == b"28 offline channel checks passed" and not result.stderr)


def main():
    token = os.environ.pop("GH_TOKEN")
    env = os.environ
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_bytes())
    fields = identity(event, env)
    phase, number, _, source, head = fields
    policy = sha(git("rev-parse", "HEAD").decode().strip())
    merged = phase == "closed"
    target = sha(event["pull_request"]["merge_commit_sha"]) if merged else head
    require(policy == (target if merged else source))
    expected_ref = "refs/heads/main" if merged else f"refs/pull/{number}/merge"
    require(env["GITHUB_REF"] == expected_ref)
    require(env["GITHUB_WORKFLOW_REF"] == f"{REPO}/{WORKFLOW}@{expected_ref}")
    execution = sha(env["GITHUB_SHA"])
    require(sha(env["GITHUB_WORKFLOW_SHA"]) == execution)
    if merged:
        require(execution == target)
    # Read the event's workflow revision as objects only. Its merge must introduce
    # exactly the single authorized request over the trusted main parent.
    require(git("remote", "get-url", "origin").decode().strip().removesuffix(".git") == "https://github.com/" + REPO)
    git("fetch", "--no-tags", "--no-recurse-submodules", "--filter=blob:none", "--depth=3", "origin", execution)
    verify_merge(execution, source, head)
    require(object_id(execution, WORKFLOW) == object_id(policy, WORKFLOW))
    pr = event["pull_request"]

    def authorize_launch():
        verify_live_grant(policy, pr)

    authorize_launch()
    exclusive(event, fields, env, token)
    blobs = verify_source(source, head, target, policy, merged)
    run_suite(blobs, authorize_launch)
    print(f"PASS synthetic-channel-v1 PR {number} {phase} revision {target}", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Synthetic channel pilot did not complete. No passing verdict.")
