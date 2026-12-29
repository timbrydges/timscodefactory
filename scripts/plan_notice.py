"""Tell the owner, once, when every task of an approved plan has merged.

  python scripts/plan_notice.py --report PLAN.json   (GH_TOKEN, GITHUB_REPOSITORY)

Reads the runner's check-step report. For each complete plan it comments on the
plan's merged drafts pull request (`Factory: approve plan <id>`): what merged, what
it cost, the database changes to apply, and how to release. A hidden marker makes the
comment one-time. Read-only otherwise: it never releases, merges or approves.
"""
import argparse
import json
import os
from pathlib import Path
import re
import urllib.error
import urllib.request

API = 'https://api.github.com'
PLAN_ID = re.compile(r'[a-z0-9][a-z0-9-]{2,79}')
RELEASABLE = {'timbrydges/bonus-library'}  # Projects with the owner's release-from-comment workflow.


def project_name(repo):
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
    from factory_runtime import projects
    try:
        return projects.by_repository(repo)['name']
    except (ValueError, KeyError):
        return repo.split('/')[1]


def marker(plan):
    return f'<!-- factory-plan-complete:{plan} -->'


def body(entry):
    plan, repo = entry['plan'], entry['repository']
    lines = [marker(plan), f'**Plan done:** every task of `{plan}` is merged into `{repo}` main '
             f"(plan spend US${entry.get('spent_usd', '0')}). Nothing is live yet."]
    if entry.get('migrations'):
        lines += ['', 'Database changes in this plan (run each in Supabase SQL Editor before releasing, '
                  'if you have not already):'] + [f'- `{m}`' for m in entry['migrations']]
    command = 'Release plan' if repo in RELEASABLE else f"Release plan for {project_name(repo)}"
    lines += ['', f'To release: comment `{command}` on this pull request; the reply gives the exact '
              'release text (projects need a Vercel project imported from their GitHub repository).']
    return '\n'.join(lines) + '\n'


class GitHub:
    def __init__(self, token, repo):
        self.token, self.repo = token, repo

    def call(self, method, path, data=None):
        request = urllib.request.Request(
            API + path, method=method, data=None if data is None else json.dumps(data).encode(),
            headers={'Authorization': f'Bearer {self.token}', 'Accept': 'application/vnd.github+json',
                     'X-GitHub-Api-Version': '2022-11-28'})
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read() or b'null')

    def plan_pull(self, plan):
        title = f'Factory: approve plan {plan}'
        for page in range(1, 6):
            pulls = self.call('GET', f'/repos/{self.repo}/pulls?state=closed&per_page=100&page={page}')
            for pull in pulls:
                if pull['title'] == title and pull.get('merged_at') and pull['head']['ref'].startswith('factory-drafts/'):
                    return pull['number']
            if len(pulls) < 100:
                break
        return None

    def comments(self, number):
        return self.call('GET', f'/repos/{self.repo}/issues/{number}/comments?per_page=100')

    def comment(self, number, text):
        self.call('POST', f'/repos/{self.repo}/issues/{number}/comments', {'body': text})


def run(report, github):
    done = []
    for entry in report.get('plans', []):
        plan = str(entry.get('plan', ''))
        if not entry.get('complete') or not PLAN_ID.fullmatch(plan) or 'repository' not in entry:
            continue
        number = github.plan_pull(plan)
        if number is None:
            done.append({'plan': plan, 'status': 'NO_PLAN_PULL_REQUEST'})
            continue
        if any(marker(plan) in (c.get('body') or '') for c in github.comments(number)):
            continue  # Already told.
        github.comment(number, body(entry))
        done.append({'plan': plan, 'status': 'NOTIFIED', 'pull_request': number})
    return done


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--report', required=True)
    args = parser.parse_args(argv)
    try:
        report = json.loads(Path(args.report).read_text())
    except (OSError, ValueError):
        print('No readable plan report; nothing to tell.')
        return 0
    github = GitHub(os.environ['GH_TOKEN'], os.environ['GITHUB_REPOSITORY'])
    try:
        print(json.dumps(run(report, github), indent=2))
    except (urllib.error.URLError, KeyError, ValueError) as error:
        # A missed notice is retried by the next run; it never fails the run.
        print(f'::warning::plan notice not sent ({type(error).__name__}); the next run retries.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
