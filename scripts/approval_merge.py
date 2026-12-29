"""One-comment plan approval: after the owner's `Approve plan` is recorded, merge its drafts PR.

  python scripts/approval_merge.py --pull NUMBER --plan FEATURE_ID --head SHA

Runs in ``factory-owner-approval`` right after the approval commit, with the
owner's narrow merge token (``FACTORY_APPROVAL_MERGE_TOKEN``: this repository only,
Contents and Pull requests). It squash-merges only when every check holds:

- the pull request is open, from this repository's ``factory-drafts/`` branch into
  main, and its head is exactly the approval commit just pushed (``--head``);
- it changes only that plan's files: ``factory/intake/features/<id>.json``,
  ``factory/intake/ideas/<id>.json``, ``factory/intake/plan-approvals/<id>.json``
  and ``MANIFEST.sha256``;
- the plan approval record is among them.

Without the token, or on any failed check, it merges nothing and says why; the
owner can still merge by hand. Per-task approvals are never merged here.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

REPOSITORY = 'timbrydges/timscodefactory'
DRAFT_BRANCH = re.compile(r'factory-drafts/[0-9]{1,20}')
FEATURE_ID = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')
SHA = re.compile(r'[0-9a-f]{40}')


def allowed_files(plan):
    return {f'factory/intake/features/{plan}.json', f'factory/intake/ideas/{plan}.json',
            f'factory/intake/plan-approvals/{plan}.json', 'MANIFEST.sha256'}


def gate(pull, files, *, plan, head):
    """None when the drafts PR may be merged for this plan approval, else the reason."""
    if not FEATURE_ID.fullmatch(plan or '') or not SHA.fullmatch(head or ''):
        return 'plan id and approval commit required'
    base, source = pull.get('base') or {}, pull.get('head') or {}
    if pull.get('state') != 'open' or pull.get('draft') or pull.get('merged'):
        return 'the pull request is not open'
    if (source.get('repo') or {}).get('full_name') != REPOSITORY or not DRAFT_BRANCH.fullmatch(source.get('ref', '')):
        return 'not a factory-drafts/ pull request from this repository'
    if base.get('ref') != 'main' or (base.get('repo') or {}).get('full_name') != REPOSITORY:
        return 'the pull request does not target main'
    if source.get('sha') != head:
        return HEAD_LAG
    names = {f.get('filename') for f in files}
    if not names or len(files) >= 100 or not names <= allowed_files(plan):
        return 'the pull request changes more than this plan'
    if f'factory/intake/plan-approvals/{plan}.json' not in names:
        return 'the plan approval record is not in the pull request'
    return None


HEAD_LAG = 'the pull request head is not the approval commit'


def run(github, *, number, plan, head, tries=12, sleep=None):
    """GitHub can report the old head for a few seconds after the approval push: wait for it."""
    import time
    sleep = time.sleep if sleep is None else sleep
    for attempt in range(tries):
        status, pull = github('GET', f'pulls/{number}')
        if status != 200:
            return {'status': 'HELD', 'reason': f'could not read the pull request (HTTP {status})'}
        status, files = github('GET', f'pulls/{number}/files?per_page=100')
        if status != 200:
            return {'status': 'HELD', 'reason': f'could not read the changed files (HTTP {status})'}
        reason = gate(pull, files, plan=plan, head=head)
        if reason != HEAD_LAG or attempt == tries - 1:
            break
        sleep(5)
    if reason:
        return {'status': 'HELD', 'reason': reason}
    status, body = github('PUT', f'pulls/{number}/merge', {
        'sha': head, 'merge_method': 'squash',
        'commit_title': f'Factory: owner-approved plan {plan} (#{number})',
        'commit_message': "Merged on the owner's plan approval comment."})
    if status != 200 or not (body or {}).get('merged'):
        return {'status': 'HELD', 'reason': f'merge refused (HTTP {status}): {str((body or {}).get("message"))[:200]}'}
    return {'status': 'MERGED', 'sha': body.get('sha')}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--pull', type=int, required=True)
    parser.add_argument('--plan', required=True)
    parser.add_argument('--head', required=True)
    args = parser.parse_args(argv)
    token = os.environ.get('FACTORY_APPROVAL_MERGE_TOKEN', '').strip()
    if not token:
        result = {'status': 'HELD', 'reason': 'no merge token configured'}
    else:
        from auto_merge import GitHub
        result = run(GitHub(token, repository=REPOSITORY), number=args.pull, plan=args.plan, head=args.head)
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
