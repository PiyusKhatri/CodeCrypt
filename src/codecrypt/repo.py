"""handles cloning a github repo into a temp dir so we can scan it."""

import re
import shutil
import tempfile

import git

# pretty loose on purpose - just enough to catch obvious garbage before
# we waste time trying to clone it. github allows dots/dashes/underscores
# in both org and repo names.
GITHUB_URL_RE = re.compile(
    r"^https?://github\.com/([\w.-]+)/([\w.-]+?)(\.git)?/?$"
)


class RepoCloneError(Exception):
    """raised when a repo url is invalid or cloning fails, message is user-facing."""


def validate_github_url(url: str) -> bool:
    return bool(GITHUB_URL_RE.match(url.strip()))


def clone_repo(url: str) -> str:
    """clones the repo (shallow, depth=1) into a fresh temp dir and returns the path.

    raises RepoCloneError with a message safe to show directly in the UI.
    """
    url = url.strip()

    if not validate_github_url(url):
        raise RepoCloneError(
            "that doesn't look like a valid github repo url. "
            "expected format: https://github.com/owner/repo"
        )

    dest = tempfile.mkdtemp(prefix="codecrypt_")

    try:
        # depth=1 since we only care about the current state of the code,
        # not history - keeps clone fast for the demo
        git.Repo.clone_from(url, dest, depth=1, single_branch=True)
    except git.exc.GitCommandError as e:
        # clean up the half-cloned dir before bailing
        shutil.rmtree(dest, ignore_errors=True)
        stderr = (e.stderr or "").lower()

        # a nonexistent/private repo usually shows up as git trying to prompt
        # for a username, since github just 401s instead of saying "not found"
        if "not found" in stderr or "could not read username" in stderr or "authentication failed" in stderr:
            raise RepoCloneError(
                "repo not found. it's either private or the url is wrong - "
                "codecrypt only works on public repos right now."
            )
        if "could not resolve host" in stderr or "unable to access" in stderr:
            raise RepoCloneError(
                "network error while cloning - check your connection and try again."
            )
        raise RepoCloneError(f"git clone failed: {e.stderr.strip() if e.stderr else str(e)}")
    except Exception as e:
        shutil.rmtree(dest, ignore_errors=True)
        raise RepoCloneError(f"something went wrong cloning the repo: {e}")

    return dest


def cleanup_repo(path: str) -> None:
    """removes the cloned repo temp dir, ignores errors if it's already gone."""
    if path:
        shutil.rmtree(path, ignore_errors=True)
