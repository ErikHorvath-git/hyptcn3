"""POST_INIT_RULE (scripts/campaign.py, package F, ZADANIE_F F2.4): on a real git repository, not the campaign tests'
fake git, which let Q139 through. The commit init froze, then the record of G4, the preregistration and deviation
rows committed after it, must count as frozen; any commit that touches a source, the protocol or the lab must not."""
import subprocess

import pytest

from scripts import campaign


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def commit(repo, files, message):
    for name, text in files.items():
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        git(repo, "add", name)
    git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", message)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    git(tmp_path, "init", "-q")
    monkeypatch.setattr(campaign, "ROOT", tmp_path)
    frozen = commit(tmp_path, {"scripts/collection.py": "code\n", "config/collection-v5.json": "{}\n",
                               "docs/ODCHYLKY_V5.sk.md": "| 1 |\n"}, "init")
    return tmp_path, frozen


def test_the_frozen_commit_itself(repo):
    _, frozen = repo
    assert campaign.frozen_commit(frozen, frozen)


def test_g4_record_preregistration_and_rows_after_init(repo):
    path, frozen = repo
    commit(path, {"docs/PREDREGISTRACIA_V5.sk.md": "pre\n"}, "preregistration")
    head = commit(path, {"data/results/gate_G4_x.json": "{}\n", "data/results/nalezy_G4_x.json": "{}\n",
                         "docs/ODCHYLKY_V5.sk.md": "| 1 |\n| 2 |\n"}, "record of G4")
    assert campaign.frozen_commit(head, frozen)


@pytest.mark.parametrize("files", [{"scripts/collection.py": "changed\n"}, {"config/collection-v5.json": "{\"a\": 1}\n"},
                                   {"lab/x.py": "new\n"}, {"data/campaigns/x.json": "{}\n"}])
def test_a_descendant_that_touches_anything_else_is_not_frozen(repo, files):
    path, frozen = repo
    commit(path, {"data/results/gate_G4_x.json": "{}\n"}, "record of G4")
    head = commit(path, files, "a change")
    assert not campaign.frozen_commit(head, frozen)


def test_a_commit_that_is_no_descendant_is_not_frozen(repo):
    path, frozen = repo
    git(path, "checkout", "-q", "--orphan", "other")
    other = commit(path, {"docs/x.md": "x\n"}, "other root")
    assert not campaign.frozen_commit(other, frozen)
    assert not campaign.frozen_commit(frozen, other)  # the frozen commit is no descendant of a later one


@pytest.mark.parametrize("bad", [None, "", "0" * 40, 5])
def test_unknown_commits_are_not_frozen(repo, bad):
    _, frozen = repo
    assert not campaign.frozen_commit(bad, frozen)


def test_a_file_moved_into_docs_is_not_frozen(repo):
    """Finding of the twelfth G0 verification: git diff detects renames by default and would list only the new path;
    with --no-renames the old path under scripts/ shows too."""
    path, frozen = repo
    git(path, "mv", "scripts/collection.py", "docs/collection.py")
    git(path, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "move")
    assert not campaign.frozen_commit(git(path, "rev-parse", "HEAD"), frozen)


def test_the_campaign_report_applies_the_same_rule(repo, monkeypatch):
    """Finding of the twelfth G0 verification: scripts/campaign_report.py compared the commits of a session and of
    its audit with the frozen one by equality; it applies POST_INIT_RULE as the runner does."""
    from scripts import campaign_report
    path, frozen = repo
    monkeypatch.setattr(campaign_report, "ROOT", path)
    records = commit(path, {"data/results/gate_G4_x.json": "{}\n"}, "record of G4")
    code = commit(path, {"scripts/collection.py": "changed\n"}, "a change")
    assert campaign_report.frozen_commit(frozen, frozen) and campaign_report.frozen_commit(records, frozen)
    assert not campaign_report.frozen_commit(code, frozen) and not campaign_report.frozen_commit("", frozen)
