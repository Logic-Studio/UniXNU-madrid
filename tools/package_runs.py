"""Resolve the three trusted CI runs for a Madrid build. Only read Actions metadata."""
import json
import os
from pathlib import Path
import re
import subprocess

from wiring import require


WORKFLOWS = {"hardware": "porting-record.yml", "efi": "uefi.yml", "xnu": "build.yml"}


def select_run(rows, repo, revision, workflow):
    """Only a completed push on the same repository and exact revision may supply sibling binaries."""
    found = [row for row in rows if row.get("status") == "completed" and row.get("conclusion") == "success"
             and row.get("event") == "push" and row.get("head_sha") == revision
             and row.get("path") == ".github/workflows/" + workflow
             and (row.get("head_repository") or {}).get("full_name") == repo
             and type(row.get("id")) is int and row["id"] > 0]
    require(found, "no successful same-revision run of " + workflow)
    return max(row["id"] for row in found)


def main():
    repo, sha = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_SHA"]
    current = int(os.environ["GITHUB_RUN_ID"])
    require(re.fullmatch(r"[\w.-]+/[\w.-]+", repo) and re.fullmatch("[a-f0-9]{40}", sha),
            "workflow identity")
    pinned = os.environ.get("KERNEL_RUN") or str(current)
    require(re.fullmatch(r"[1-9][0-9]*", pinned), "invalid kernel run")

    def read(path):
        return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/actions/{path}"]))

    runs = {}
    for job, workflow in WORKFLOWS.items():
        if job == "xnu":
            row = read("runs/" + pinned)
            require(row["head_sha"] == sha and row["path"] == ".github/workflows/" + workflow
                    and row["head_repository"]["full_name"] == repo and row["id"] == int(pinned)
                    and row["event"] in ("push", "workflow_dispatch")
                    and (row["id"] == current or row["conclusion"] == "success"), "wrong kernel run")
            runs[job] = row["id"]
        else:
            matches = read(f"workflows/{workflow}/runs?event=push&head_sha={sha}&status=success")
            runs[job] = select_run(matches["workflow_runs"], repo, sha, workflow)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="ascii") as output:
        for key, value in runs.items():
            print(f"{key}={value}", file=output)
            print(f"{key} https://github.com/{repo}/actions/runs/{value}")
    manifest = {"repository": repo, "revision": sha, "runs": runs}
    Path("runs.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
