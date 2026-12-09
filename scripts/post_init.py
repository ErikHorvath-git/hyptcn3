"""POST_INIT_RULE (scripts/campaign.py, package F, ZADANIE_F F2.4): whether a commit counts as a campaign's frozen
commit. Shared by scripts/campaign.py (verify_frozen, the provenance of a session, the environment of an audit) and
scripts/campaign_report.py (its provenance check, which must apply the runner's rule, DEFINITIONS campaign_provenance);
a module of its own so that the report imports nothing of the measurement code's extractor. `git` is the caller's git
runner: git(*args) -> stdout without the final newline, raising subprocess.CalledProcessError on failure."""
import subprocess

POST_INIT_PATHS = ("docs/", "data/results/")


def frozen_commit(commit, frozen, git):
    """The frozen commit itself, or a descendant of it whose difference from it lies only under POST_INIT_PATHS. The
    merge base must be the frozen commit named in full (an empty or other answer of git refuses), and renames are not
    detected (--no-renames), so a file moved in from elsewhere shows its old path too (finding of the twelfth G0
    verification)."""
    if commit == frozen:
        return True
    if type(commit) is not str or not commit or type(frozen) is not str or not frozen:
        return False
    try:
        full = git("rev-parse", "--verify", "--quiet", frozen + "^{commit}")
        if not full or git("merge-base", frozen, commit) != full:
            return False
        changed = [name for name in git("diff", "--no-renames", "--name-only", frozen, commit).splitlines() if name]
    except subprocess.CalledProcessError:
        return False
    return all(name.startswith(POST_INIT_PATHS) for name in changed)
