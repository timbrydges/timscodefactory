"""Merge fully gated Factory pull requests into each registered project's main. Never releases.

  python scripts/auto_merge.py --state-dir DIR --control FILE [--wait SECONDS]

Runs only when the owner's cloud activation record says "auto_merge": true and the
Factory is not paused. Reads BONUS_LIBRARY_TOKEN from the environment. A pull
request is merged (squash, pinned to its exact head commit) only when every gate
holds:

  - it is an open, non-draft PR from a registered project's own factory/<attempt> branch into
    its main, and the attempt belongs to that project;
  - the attempt's result on the state branch is a completed, accepted review with
    reviewer APPROVE, QA APPROVE when QA ran, passing tests and no uncertain cost;
  - the PR is exactly the one commit the Factory published, bound to that result's
    artifact digest (anyone pushing more commits stops it);
  - every check run and commit status on that commit finished green (at least one);
  - GitHub reports it mergeable.

Anything else is left for the owner and named in the report. Production is untouched:
releasing stays the owner's exact phrase.
"""
import argparse
from datetime import datetime, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))

import cloud_runner  # noqa: E402
from factory_runtime import projects  # noqa: E402

REPOSITORY = cloud_runner.SOURCE_REPOSITORY
BRANCH = re.compile(r'factory/([a-z0-9-]{1,80}-[0-9]{3})')
GREEN = {'success', 'skipped', 'neutral'}
PENDING, READY, HOLD = 'PENDING', 'READY', 'HOLD'


class GitHub:
    """REST client for one repository (``for_repository`` gives another with the same token)."""
    def __init__(self, token, urlopen=urllib.request.urlopen, repository=REPOSITORY):
        self.token, self.urlopen, self.repository = token, urlopen, repository

    def for_repository(self, repository):
        return GitHub(self.token, self.urlopen, repository)

    def __call__(self, method, path, body=None):
        request = urllib.request.Request(
            f'https://api.github.com/repos/{self.repository}/{path}', method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={'Authorization': f'Bearer {self.token}', 'Accept': 'application/vnd.github+json',
                     'Content-Type': 'application/json', 'User-Agent': 'tims-software-factory'})
        try:
            with self.urlopen(request, timeout=60) as response:
                return response.status, json.loads(response.read(5_000_000) or b'null')
        except urllib.error.HTTPError as error:
            try:
                detail = json.loads(error.read(100_000) or b'null')
            except ValueError:
                detail = None
            return error.code, detail


def result_gate(result, retired=()):
    """None when the attempt's own evidence allows merging, else the reason it does not."""
    if not isinstance(result, dict):
        return 'no readable attempt result on the state branch'
    outcome = result.get('outcome') or {}
    stages = result.get('stages') or {}
    if outcome.get('status') != 'TICK_COMPLETED' or (outcome.get('result') or {}).get('status') != 'REVIEW_ACCEPTED':
        return 'attempt did not complete with an accepted review'
    if (stages.get('reviewer') or {}).get('verdict') != 'APPROVE':
        return 'independent reviewer did not approve'
    if 'qa' in stages and stages['qa'].get('verdict') != 'APPROVE':
        return 'QA did not approve'
    if result.get('tests') != 'TESTS_PASSED_REVIEW_REQUIRED':
        return 'sandbox tests did not pass'
    try:
        if Decimal(str(result.get('uncertain_max_usd', '0'))) != 0:
            return 'attempt has uncertain provider cost'
    except ArithmeticError:
        return 'attempt cost is unreadable'
    if not str((outcome.get('result') or {}).get('artifact_digest', '')).startswith('sha256:'):
        return 'attempt has no artifact digest'
    return None


def checks_gate(github, sha):
    """READY when every check and status on sha is green, PENDING while any runs, else HOLD."""
    code, runs = github('GET', f'commits/{sha}/check-runs?per_page=100')
    if code == 200:
        runs = runs.get('check_runs', [])
    else:
        # Fine-grained tokens may lack Checks access; the repository's own Actions runs for this
        # exact commit carry the same verdicts (needs Actions: read).
        code, listed = github('GET', f'actions/runs?head_sha={sha}&per_page=100')
        if code != 200:
            return HOLD, 'could not read CI for the head commit (token needs Actions: read)'
        runs = [{'name': r.get('name'), 'status': r.get('status'), 'conclusion': r.get('conclusion')}
                for r in listed.get('workflow_runs', []) if r.get('head_sha') == sha]
    code, combined = github('GET', f'commits/{sha}/status')
    if code != 200:
        return HOLD, 'could not read commit statuses for the head commit (token needs Commit statuses: read)'
    statuses = combined.get('statuses', [])
    if not runs and not statuses:
        return PENDING, 'no CI reported yet'
    if any(r.get('status') != 'completed' for r in runs) or any(s.get('state') == 'pending' for s in statuses):
        return PENDING, 'CI still running'
    bad = [r.get('name') for r in runs if r.get('conclusion') not in GREEN] + \
          [s.get('context') for s in statuses if s.get('state') != 'success']
    if bad:
        return HOLD, 'CI not green: ' + ', '.join(map(str, bad))[:200]
    if not any(r.get('conclusion') == 'success' for r in runs) and not statuses:
        return HOLD, 'no successful check'
    return READY, ''


def evaluate(github, pr, state_dir, retired=(), repository=REPOSITORY):
    """(verdict, reason, attempt) for one open pull request on a registered repository."""
    head = pr.get('head') or {}
    match = BRANCH.fullmatch(str(head.get('ref', '')))
    if not match:
        return None, 'not a Factory branch', None
    attempt = match.group(1)
    if (head.get('repo') or {}).get('full_name') != repository or (pr.get('base') or {}).get('ref') != 'main':
        return HOLD, 'not from the project repository into main', attempt
    if pr.get('draft'):
        return HOLD, 'draft pull request', attempt
    path = Path(state_dir) / 'results' / f'{attempt}.json'
    try:
        result = json.loads(path.read_text())
    except (OSError, ValueError):
        result = None
    try:
        task = projects.task_of_attempt(attempt)
        owner = projects.split_task(task)[0]['repository']
    except ValueError:
        return HOLD, 'attempt belongs to no registered project', attempt
    if owner != repository:
        return HOLD, 'attempt belongs to another project', attempt
    if task in retired:
        return HOLD, 'task is retired', attempt
    reason = result_gate(result)
    if reason:
        return HOLD, reason, attempt
    digest = result['outcome']['result']['artifact_digest']
    code, commits = github('GET', f"pulls/{pr['number']}/commits?per_page=5")
    if code != 200 or not isinstance(commits, list):
        return HOLD, 'could not read the pull request commits', attempt
    if len(commits) != 1 or commits[0].get('sha') != head.get('sha'):
        return HOLD, 'pull request is not exactly the Factory-published commit', attempt
    message = (commits[0].get('commit') or {}).get('message', '')
    if f'Artifact: {digest}\n' not in message or 'reviewer verdict APPROVE' not in message:
        return HOLD, 'commit is not bound to the approved artifact', attempt
    verdict, reason = checks_gate(github, head['sha'])
    if verdict != READY:
        return verdict, reason, attempt
    code, detail = github('GET', f"pulls/{pr['number']}")
    if code != 200:
        return HOLD, 'could not read mergeability', attempt
    if detail.get('mergeable') is None:
        return PENDING, 'GitHub is still computing mergeability', attempt
    if not detail.get('mergeable') or detail.get('head', {}).get('sha') != head['sha']:
        return HOLD, 'not mergeable at the gated commit', attempt
    return READY, '', attempt


def run(github, *, state_dir, activation, control, wait=0, sleep=time.sleep, now=None, repositories=None):
    if activation is None or not activation.get('auto_merge'):
        return {'status': 'OFF', 'reason': 'auto_merge is not enabled in the activation record'}
    if control is None or control.get('paused') is not False:
        return {'status': 'PAUSED', 'reason': 'the Factory is paused (or its control record is unreadable)'}
    retired = set(activation.get('retired', []))
    deadline = time.monotonic() + wait
    if repositories is None:
        repositories = [p['repository'] for p in projects.all_projects().values()]
    while True:
        report, waiting, errors = [], False, []
        for repository in repositories:
            client = github.for_repository(repository) if hasattr(github, 'for_repository') else github
            code, pulls = client('GET', 'pulls?state=open&per_page=100')
            if code != 200 or not isinstance(pulls, list):
                errors.append(f'{repository}: could not list pull requests (HTTP {code})')
                continue
            for pr in pulls:
                entry = _consider(client, pr, state_dir, retired, repository)
                if entry:
                    waiting = waiting or entry['verdict'] == PENDING
                    report.append(entry)
        if errors:
            return {'status': 'ERROR', 'reason': '; '.join(errors), 'pull_requests': report}
        if not waiting or time.monotonic() >= deadline:
            return {'status': 'CHECKED', 'checked_at': (now or datetime.now(timezone.utc)).isoformat(timespec='seconds'),
                    'pull_requests': report}
        sleep(60)


def _consider(github, pr, state_dir, retired, repository):
    """Evaluate one pull request and merge it when every gate holds; None if not the Factory's."""
    verdict, reason, attempt = evaluate(github, pr, state_dir, retired, repository)
    if verdict is None:
        return None
    entry = {'repository': repository, 'pr': pr['number'], 'attempt': attempt, 'verdict': verdict,
             'reason': reason}
    if verdict != READY:
        return entry
    code, body = github('PUT', f"pulls/{pr['number']}/merge",
                        {'sha': pr['head']['sha'], 'merge_method': 'squash',
                         'commit_title': f"{pr['title']} (#{pr['number']})"[:250]})
    if code == 200 and (body or {}).get('merged'):
        entry.update(verdict='MERGED', merge_sha=body.get('sha'))
        github('POST', f"issues/{pr['number']}/comments", {'body': (
            f"Merged by the Factory: attempt `{attempt}` passed every gate (independent review, "
            f"QA, sandbox tests, green CI, exact commit `{pr['head']['sha'][:12]}`). "
            "Production is unchanged until the owner releases.")})
    else:
        entry.update(verdict=HOLD, reason=f'merge refused (HTTP {code}): '
                     + str((body or {}).get('message', ''))[:200])
    return entry


def merged_count(report_path):
    """How many pull requests a printed run report says were merged; unreadable counts as none."""
    try:
        report = json.loads(Path(report_path).read_text())
        return sum(1 for p in report.get('pull_requests', []) if p.get('verdict') == 'MERGED')
    except (OSError, ValueError, AttributeError, TypeError):
        return 0


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ['merged-count']:
        counter = argparse.ArgumentParser(prog='auto_merge.py merged-count')
        counter.add_argument('--report', required=True)
        print(merged_count(counter.parse_args(argv[1:]).report))
        return 0
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--state-dir', required=True)
    parser.add_argument('--control', required=True)
    parser.add_argument('--wait', type=int, default=0, help='seconds to wait for running CI (max 1800)')
    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc)
    activation = cloud_runner.read_cloud_activation(cloud_runner.ACTIVATION, now)
    control_path = Path(args.control)
    try:
        control = json.loads(control_path.read_text()) if control_path.is_file() else {'paused': False}
    except ValueError:
        control = None
    token = os.environ.pop('BONUS_LIBRARY_TOKEN', '').strip()
    if not token:
        raise SystemExit('BONUS_LIBRARY_TOKEN is required')
    result = run(GitHub(token), state_dir=args.state_dir, activation=activation, control=control,
                 wait=max(0, min(args.wait, 1800)), now=now)
    token = None
    print(json.dumps(result, indent=2))
    held = [p for p in result.get('pull_requests', []) if p['verdict'] == HOLD]
    return 1 if result['status'] == 'ERROR' or held else 0


if __name__ == '__main__':
    raise SystemExit(main())
