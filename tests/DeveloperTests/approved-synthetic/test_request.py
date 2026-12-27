"""Offline tests for the synthetic pull_request pilot. Uses only a disposable Git repo."""
import contextlib
from datetime import datetime, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("channel", ROOT / ".github/uddl-pilot/channel.py")
channel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(channel)
START = "2026-01-01T18:00:00Z"
END = "2026-01-01T20:00:00Z"
CREATED = "2026-01-01T18:05:00Z"


def git(*args, cwd=None):
    return subprocess.check_output(["git", *args], cwd=cwd, stderr=subprocess.PIPE)


def write(name, data):
    path = Path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def commit(message):
    git("add", "--all")
    git("commit", "-qm", message)
    return git("rev-parse", "HEAD").decode().strip()


class Pilot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.addClassCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        git("init", "-q", "-b", "main")
        git("config", "user.name", "Offline fixture")
        git("config", "user.email", "offline@example.invalid")
        git("config", "core.autocrlf", "false")
        for path in (channel.WORKFLOW, channel.POLICY):
            write(path, (ROOT / path).read_bytes())
        for name in channel.PINS:
            path = channel.SUITE + name
            write(path, git("show", f"HEAD:{path}", cwd=ROOT))
        cls.grant = channel.GRANT + f"requester={channel.OWNER_ID}\nstart={START}\nend={END}\n".encode()
        write(channel.ACTIVATION, cls.grant)
        cls.source = commit("fixture base")
        git("switch", "-qc", "request")
        cls.marker = f".github/uddl-test-requests/{cls.source}.txt"
        write(cls.marker, channel.request_bytes(cls.source))
        cls.head = commit("fixture request")
        git("switch", "-q", "main")
        git("merge", "--no-ff", "-qm", "fixture merge", cls.head)
        cls.merge = git("rev-parse", "HEAD").decode().strip()
        cls.tree = git("rev-parse", "HEAD^{tree}").decode().strip()
        cls.preview = git("commit-tree", cls.tree, "-p", cls.source, "-p", cls.head,
                          "-m", "preview merge").decode().strip()

    def configure(self, closed=False):
        phase = "closed" if closed else "opened"
        policy = self.merge if closed else self.source
        git("switch", "--detach", "-q", policy)
        branch = "ci/synthetic/r-" + self.source
        rid = {"id": channel.REPO_ID}
        owner = {"id": channel.OWNER_ID}
        self.event = {"number": 42, "action": phase, "sender": owner.copy(),
                      "repository": {**rid, "private": False},
                      "pull_request": {"number": 42, "state": "closed" if closed else "open",
                                       "user": owner.copy(), "created_at": CREATED, "draft": False,
                                       "merged_at": "2026-01-01T19:00:00Z" if closed else None,
                                       "merged": closed, "merged_by": owner.copy() if closed else None,
                                       "merge_commit_sha": self.merge if closed else self.preview,
                                       "head": {"sha": self.head, "repo": rid.copy(), "ref": branch},
                                       "base": {"sha": self.source, "repo": rid.copy(), "ref": "main"}}}
        ref = "refs/heads/main" if closed else "refs/pull/42/merge"
        execution = self.merge if closed else self.preview
        self.env = dict(GITHUB_REPOSITORY=channel.REPO, GITHUB_EVENT_NAME="pull_request",
                        GITHUB_RUN_ATTEMPT="1", GITHUB_ACTOR_ID=str(channel.OWNER_ID),
                        RUNNER_ENVIRONMENT="github-hosted", GITHUB_RUN_ID="11", GH_TOKEN="offline",
                        GITHUB_REF=ref, GITHUB_WORKFLOW_REF=f"{channel.REPO}/{channel.WORKFLOW}@{ref}",
                        GITHUB_SHA=execution, GITHUB_WORKFLOW_SHA=execution)
        self.row = {"id": 11, "workflow_id": 3, "run_number": 11, "run_attempt": 1,
                    "created_at": CREATED, "head_sha": self.head, "head_branch": branch,
                    "event": "pull_request", "path": channel.WORKFLOW, "actor": owner,
                    "repository": rid, "head_repository": rid,
                    "display_title": f"Synthetic channel PR 42 {phase} {self.head}"}
        self.rows = [self.row]
        if closed:
            self.rows.append({**self.row, "id": 10, "run_number": 10, "conclusion": "success",
                              "display_title": f"Synthetic channel PR 42 opened {self.head}"})
        self.step = {"name": f"Verify synthetic-channel-v1 opened revision {self.head}", "conclusion": "success"}
        self.job = {"run_id": 10, "name": "check", "conclusion": "success",
                    "completed_at": "2026-01-01T18:12:00Z", "steps": [self.step]}
        self.main_reads = [policy] * 4
        self.clock = [datetime(2026, 1, 1, 19, tzinfo=timezone.utc)] * 2

    def run_channel(self, expect_pass=False):
        original_git = channel.git
        def transport(*args):
            if args[0] == "fetch":
                self.assertEqual(args[-1], self.env["GITHUB_SHA"])
                return b""
            if args[0] == "ls-remote":
                return (self.main_reads.pop(0) + "\trefs/heads/main\n").encode()
            if args[0] == "remote":
                return ("https://github.com/" + channel.REPO).encode()
            return original_git(*args)

        def api(path, params, token):
            if path == "pulls":
                return [{"number": 42}]
            if path == "actions/runs/11":
                return self.row
            if path == "actions/workflows/3/runs":
                self.assertEqual(params["event"], "pull_request")
                return {"total_count": len(self.rows), "workflow_runs": self.rows}
            self.assertEqual(path, "actions/runs/10/attempts/1/jobs")
            return {"total_count": 1, "jobs": [self.job]}

        clock = self.clock
        class Clock(datetime):
            @classmethod
            def now(cls, tz):
                return clock.pop(0)

        with tempfile.TemporaryDirectory() as data, contextlib.ExitStack() as stack:
            event_path = Path(data) / "event.json"
            event_path.write_text(json.dumps(self.event))
            stack.enter_context(patch.dict(os.environ, {**self.env, "GITHUB_EVENT_PATH": str(event_path)}))
            stack.enter_context(patch.object(channel, "api", side_effect=api))
            stack.enter_context(patch.object(channel, "git", side_effect=transport))
            stack.enter_context(patch.object(channel, "datetime", Clock))
            real_run = subprocess.run
            launches = []
            def witness(argv, *args, **kwargs):
                if argv[0] == sys.executable:
                    launches.append(argv)
                return real_run(argv, *args, **kwargs)
            stack.enter_context(patch.object(subprocess, "run", side_effect=witness))
            out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            if expect_pass:
                channel.main()
                phase = self.event["action"]
                target = self.head if phase == "opened" else self.merge
                self.assertEqual(out.getvalue(), f"PASS synthetic-channel-v1 PR 42 {phase} revision {target}\n")
                self.assertEqual(len(launches), 1)
            else:
                with self.assertRaises((ValueError, KeyError)):
                    channel.main()
                self.assertEqual(launches, [])
                self.assertEqual(out.getvalue(), "")

    def test_hosted_shapes_offline(self):
        for closed in (False, True):
            with self.subTest(closed=closed):
                self.configure(closed)
                self.run_channel(expect_pass=True)

    def test_event_and_revision_controls(self):
        for closed in (False, True):
            for case in ("fork", "sender", "requester", "base", "workflow-ref", "workflow-sha",
                         "rerun", "old-event", "wrong-tree-parents", "missing-pr", "duplicate"):
                with self.subTest(closed=closed, case=case):
                    self.configure(closed)
                    pr = self.event["pull_request"]
                    if case == "fork":
                        pr["head"]["repo"]["id"] += 1
                    if case == "sender":
                        self.event["sender"]["id"] += 1
                    if case == "requester":
                        pr["user"]["id"] += 1
                    if case == "base":
                        pr["base"]["sha"] = self.head
                    if case == "workflow-ref":
                        self.env["GITHUB_WORKFLOW_REF"] += "other"
                    if case == "workflow-sha":
                        self.env["GITHUB_WORKFLOW_SHA"] = self.source
                    if case == "rerun":
                        self.env["GITHUB_RUN_ATTEMPT"] = "2"
                    if case == "old-event":
                        self.env["GITHUB_EVENT_NAME"] = "pull_request_target"
                    if case == "wrong-tree-parents":
                        self.env.update(GITHUB_SHA=self.head, GITHUB_WORKFLOW_SHA=self.head)
                    if case == "missing-pr":
                        del self.event["pull_request"]
                    if case == "duplicate":
                        self.rows.append({**self.row, "id": 7, "run_number": 7})
                    self.run_channel()

    def test_final_grant(self):
        for closed in (False, True):
            for hazard in ("expires", "withdrawn", "moves-during-read"):
                with self.subTest(closed=closed, hazard=hazard):
                    self.configure(closed)
                    if hazard == "expires":
                        self.clock[-1] = datetime.fromisoformat(END)
                    if hazard == "withdrawn":
                        self.main_reads[2] = self.head
                    if hazard == "moves-during-read":
                        self.main_reads[3] = self.head
                    self.run_channel()

    def test_prior_receipt(self):
        for case in ("missing", "rerun", "different-head", "wrong-path", "wrong-repo", "skip", "wrong-step", "wrong-run", "late-pass", "ambiguous-time"):
            with self.subTest(case=case):
                self.configure(True)
                prior = self.rows[1]
                if case == "missing":
                    self.rows.pop()
                if case == "rerun":
                    prior["run_attempt"] = 2
                if case == "different-head":
                    prior["head_sha"] = self.source
                if case == "wrong-path":
                    prior["path"] = "other"
                if case == "wrong-repo":
                    prior["head_repository"] = {"id": 999}
                if case == "skip":
                    self.step["conclusion"] = "skipped"
                if case == "wrong-step":
                    self.step["name"] += "other"
                if case == "wrong-run":
                    self.job["run_id"] = 6
                if case == "late-pass":
                    self.job["completed_at"] = "2026-01-01T19:00:01Z"
                if case == "ambiguous-time":
                    self.job["completed_at"] = self.event["pull_request"]["merged_at"]
                self.run_channel()

    def test_request_only(self):
        for name in (channel.POLICY, channel.WORKFLOW, "unrelated.txt", self.marker):
            with self.subTest(path=name):
                git("switch", "--detach", "-q", self.source)
                write(self.marker, channel.request_bytes(self.source))
                write(name, b"unexpected data")
                changed = commit("offline negative control")
                with self.assertRaises(ValueError):
                    channel.verify_source(self.source, changed, changed, self.source, False)

    def test_merge_topology(self):
        wrong_tree = git("rev-parse", self.source + "^{tree}").decode().strip()
        for tree, parents in ((wrong_tree, [self.source, self.head]),
                              (self.tree, [self.head, self.source]), (self.tree, [self.head])):
            args = [arg for parent in parents for arg in ("-p", parent)]
            revision = git("commit-tree", tree, *args, "-m", "offline merge control").decode().strip()
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                channel.verify_merge(revision, self.source, self.head)

    def test_shallow_fetch_and_git_objects(self):
        # Mirror the hosted checkout depth, then exercise the pilot's fetch and
        # ancestry checks through local file transport with no network or token.
        fixture = Path.cwd()
        for closed in (False, True):
            policy = self.merge if closed else self.source
            execution = self.merge if closed else self.preview
            with self.subTest(closed=closed), tempfile.TemporaryDirectory() as folder:
                git("init", "-q", folder)
                git("remote", "add", "origin", fixture.as_uri(), cwd=folder)
                git("fetch", "--depth=1", "origin", policy, cwd=folder)
                git("checkout", "--detach", "-q", policy, cwd=folder)
                with contextlib.chdir(folder):
                    channel.git("fetch", "--no-tags", "--no-recurse-submodules", "--filter=blob:none",
                                "--depth=3", "origin", execution)
                    channel.verify_merge(execution, self.source, self.head)
                    blobs = channel.verify_source(self.source, self.head,
                                                  self.merge if closed else self.head, policy, closed)
                    self.assertEqual(set(blobs), set(channel.PINS))

    def test_workflow_controller_checkout(self):
        # Exercise the actual inline PowerShell from the prospective workflow.
        # No repository program runs in either bootstrap step.
        workflow = (ROOT / channel.WORKFLOW).read_text()
        sections = workflow.split("      - name: ")[1:]
        self.assertEqual(len(sections), 4)
        select, checkout, confirm, execute = sections
        self.assertIn("id: controller\n", select)
        self.assertIn("uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803\n", checkout)
        self.assertEqual([line.strip() for line in checkout.splitlines() if line.strip().startswith("ref:")],
                         ["ref: ${{ steps.controller.outputs.sha }}"])
        self.assertIn("repository: AnthonyCOlsen/DatabaseDistributedLedger\n", checkout)
        self.assertIn("persist-credentials: false\n", checkout)
        self.assertIn("CONTROLLER_SHA: ${{ steps.controller.outputs.sha }}", confirm)
        self.assertNotIn("GH_TOKEN", select + checkout + confirm)
        self.assertIn("GH_TOKEN: ${{ github.token }}", execute)
        self.assertIn("python -I -B .github/uddl-pilot/channel.py", execute)

        def inline(section):
            body = section.split("        run: |\n", 1)[1].rstrip().splitlines()
            self.assertTrue(all(line.startswith("          ") for line in body))
            return "\n".join(line[10:] for line in body)

        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "output"
            payload = Path(folder) / "event.json"
            def run(section, env):
                return subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", inline(section)],
                                      env={**os.environ, **env}, capture_output=True, timeout=20).returncode

            for case in ("open", "merged", "missing-base", "branch-ref", "wrong-branch", "missing-merge",
                         "different-merge", "closed-unmerged", "wrong-event-ref"):
                closed = case in ("merged", "missing-merge", "different-merge", "closed-unmerged", "wrong-event-ref")
                self.configure(closed)
                pr = self.event["pull_request"]
                env = {**self.env, "GITHUB_OUTPUT": str(output), "GITHUB_EVENT_PATH": str(payload)}
                env.pop("GH_TOKEN")
                if case == "missing-base":
                    del pr["base"]["sha"]
                if case == "branch-ref":
                    pr["base"]["sha"] = "refs/heads/main"
                if case == "wrong-branch":
                    pr["head"]["ref"] += "other"
                if case == "missing-merge":
                    del pr["merge_commit_sha"]
                if case == "different-merge":
                    env["GITHUB_SHA"] = self.head
                if case == "closed-unmerged":
                    pr["merged"] = False
                if case == "wrong-event-ref":
                    env["GITHUB_REF"] = "refs/pull/42/merge"
                payload.write_text(json.dumps(self.event))
                output.write_bytes(b"")
                with self.subTest(case=case):
                    result = run(select, env)
                    if case in ("open", "merged"):
                        pin = self.merge if closed else self.source
                        self.assertEqual(result, 0)
                        self.assertEqual(output.read_text().strip(), f"sha={pin}")
                        self.assertEqual(run(confirm, {**env, "CONTROLLER_SHA": pin}), 0)
                        self.assertNotEqual(run(confirm, {**env, "CONTROLLER_SHA": self.head}), 0)
                    else:
                        self.assertNotEqual(result, 0)
                        self.assertEqual(output.read_bytes(), b"")

    def test_grant_scope(self):
        now = datetime.fromisoformat(CREATED)
        for raw in (self.grant.replace(b"event=pull_request\n", b""),
                    self.grant.replace(b"20:00", b"20:01"),
                    self.grant.replace(b"artifacts=none", b"artifacts=all")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                channel.active_grant(raw, CREATED, now, channel.OWNER_ID)


if __name__ == "__main__":
    unittest.main(verbosity=2)
