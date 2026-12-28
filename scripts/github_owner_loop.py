"""Owner loop on GitHub: draft ready tasks and record the owner's approval comment.

  python scripts/github_owner_loop.py draft --repo DIR
      Advances every feature in factory/intake/features against DIR (a clone of
      the target repository) and prints the newly drafted tasks and their
      approval phrases. Drafting never approves, runs or spends.

  python scripts/github_owner_loop.py approve-comment --event FILE
      Reads a GitHub ``issue_comment`` event. Records an approval only when the
      comment was just created by the owner's GitHub account (id 214414801) on a
      pull request from a ``factory-drafts/`` branch of this repository, and its
      whole text is exactly one task's approval phrase. The phrase binds the
      task's contract digest, so an edited contract needs a new phrase. Prints the
      approved task id; anything else changes nothing.
"""
import argparse
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

OWNER_GITHUB_ID = 214414801
REPOSITORY = 'timbrydges/timscodefactory'
DRAFT_BRANCH = re.compile(r'factory-drafts/[0-9]{1,20}')
from factory_runtime import projects  # noqa: E402
PHRASE = re.compile(r'Approve task (%s) ([0-9a-f]{12})' % projects.task_pattern(short=r'[a-z0-9-]{1,60}'))
PLAN_PHRASE = re.compile(r'Approve plan ([a-z0-9][a-z0-9-]{2,62}) ([0-9a-f]{12})')


def clones(values):
    """{repository: clone dir} from ``--repo owner/name=DIR`` (a bare DIR means bonus-library)."""
    found = {}
    for value in values:
        repository, sep, folder = value.partition('=')
        if not sep:
            repository, folder = 'timbrydges/bonus-library', value
        found[projects.by_repository(repository)['repository']] = folder
    return found


def draft(repos, features=None):
    """Advance every feature whose project has a clone here; others wait for theirs."""
    import feature_pipeline
    repos = clones([repos]) if isinstance(repos, str) else dict(repos)
    folder = Path(features) if features else feature_pipeline.FEATURES
    drafted = []
    for path in sorted(folder.glob('*.json')):
        feature = json.loads(path.read_bytes())
        repository = feature.get('repository')
        if repository not in repos or 'budget_usd' in feature:
            continue  # Plans run under their one plan approval, not per-task phrases.
        result = feature_pipeline.advance(path.stem, repos[repository], features=folder)
        drafted += result['drafted']
    return drafted


def approval_from_event(event):
    """Return (task_id, phrase) for an owner approval comment, or raise ValueError."""
    if event.get('action') != 'created':
        raise ValueError('only newly created comments count')
    comment, issue = event.get('comment') or {}, event.get('issue') or {}
    user = comment.get('user') or {}
    if type(user.get('id')) is not int or user['id'] != OWNER_GITHUB_ID or user.get('type') != 'User':
        raise ValueError("only the owner's own account may approve")
    if (event.get('repository') or {}).get('full_name') != REPOSITORY or not issue.get('pull_request'):
        raise ValueError('approvals are taken only on pull requests in this repository')
    body = comment.get('body')
    text = body.strip() if type(body) is str else ''
    match = PHRASE.fullmatch(text) or PLAN_PHRASE.fullmatch(text)
    if not match:
        raise ValueError('the comment must be exactly one approval phrase')
    return match.group(1), match.group(0)


def check_branch(pull):
    head = pull.get('head') or {}
    if (head.get('repo') or {}).get('full_name') != REPOSITORY or not DRAFT_BRANCH.fullmatch(head.get('ref', '')):
        raise ValueError('approvals are taken only on factory-drafts/ pull requests')
    if pull.get('state') != 'open':
        raise ValueError('the pull request is not open')
    return head['ref']


def approve_comment(event, *, approve=None, approve_plan=None):
    task, phrase = approval_from_event(event)
    if PLAN_PHRASE.fullmatch(phrase):
        if approve_plan is None:
            import plan_approval
            approve_plan = plan_approval.approve
        record = approve_plan(task, phrase)
        return {'status': 'PLAN_APPROVED', 'task': f"plan {task}", 'plan': task, 'budget_usd': record['budget_usd']}
    if approve is None:
        import task_intake
        approve = task_intake.approve
    return {**approve(task, phrase), 'task': task}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    d = sub.add_parser('draft'); d.add_argument('--repo', required=True, action='append',
        help='clone of a registered project: owner/name=DIR (a bare DIR is bonus-library); repeatable')
    a = sub.add_parser('approve-comment'); a.add_argument('--event', required=True)
    b = sub.add_parser('check-branch'); b.add_argument('--pull', required=True)
    args = parser.parse_args(argv)
    if args.command == 'draft':
        print(json.dumps(draft(clones(args.repo))))
    elif args.command == 'check-branch':
        print(check_branch(json.loads(Path(args.pull).read_text())))
    else:
        print(json.dumps(approve_comment(json.loads(Path(args.event).read_text()))))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
