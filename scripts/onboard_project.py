"""Register a project from one owner comment: `Add project <owner>/<repo>` (optional `as <name>`).

  python scripts/onboard_project.py --event EVENT.json --registry DIR --result RESULT.json
      (PROJECT_TOKEN: the Factory's project token, read-only use here)

Looks up the repository's numeric id and picks a trusted check profile from its
package.json: a `next` dependency (with package-lock.json) means nextjs-typescript;
a `test` script means node-test; anything else is refused. The source-app
installation is reused from a registered project with the same owner, never
guessed. Writes factory/runner/projects/<name>.json and validates the whole
registry; the workflow puts it on a pull request the owner merges. Nothing is
built, approved or spent here, and no record can carry a command.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from factory_runtime import projects  # noqa: E402

OWNER_ID = 214414801
API = 'https://api.github.com'
COMMAND = re.compile(r'add project ([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})(?: as ([a-z0-9-]{3,40}))?', re.I)


def parse(body):
    """(owner/repo, name or None) from a one-line command, else None."""
    lines = [line.strip() for line in (body or '').strip().splitlines() if line.strip()]
    found = COMMAND.fullmatch(lines[0]) if len(lines) == 1 else None
    if not found:
        return None
    return f'{found.group(1)}/{found.group(2)}', found.group(3)


def default_name(repo):
    return re.sub(r'[^a-z0-9-]+', '-', repo.split('/')[1].lower()).strip('-')


class GitHub:
    def __init__(self, token):
        self.token = token

    def get(self, path):
        """JSON body, or None when GitHub answers 404 (missing, or the token cannot see it)."""
        request = urllib.request.Request(API + path, headers={
            'Authorization': f'Bearer {self.token}', 'Accept': 'application/vnd.github+json',
            'X-GitHub-Api-Version': '2022-11-28'})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.loads(response.read())
        except urllib.error.HTTPError as error:
            if error.code in (403, 404):
                return None
            raise

    def file(self, repo, path):
        found = self.get(f'/repos/{repo}/contents/{path}')
        if not isinstance(found, dict) or found.get('type') != 'file':
            return None
        return base64.b64decode(found.get('content', ''))


def profile_for(github, repo):
    """(check profile, None) or (None, reason)."""
    raw = github.file(repo, 'package.json')
    if raw is None:
        return None, 'it has no package.json at the repository root (the Factory supports npm projects only)'
    try:
        package = json.loads(raw)
    except ValueError:
        return None, 'its package.json is not valid JSON'
    if not isinstance(package, dict):
        return None, 'its package.json is not an object'
    dependencies = {**(package.get('dependencies') or {}), **(package.get('devDependencies') or {})}
    if 'next' in dependencies:
        if github.file(repo, 'package-lock.json') is None:
            return None, 'it is a Next.js project without package-lock.json (run `npm install` and commit the lockfile)'
        return 'nextjs-typescript', None
    if isinstance(package.get('scripts'), dict) and package['scripts'].get('test'):
        return 'node-test', None
    return None, 'its package.json has no `next` dependency and no `test` script'


def onboard(event, *, registry, github):
    comment = event.get('comment') or {}
    if (comment.get('user') or {}).get('id') != OWNER_ID:
        return {'status': 'IGNORED'}
    parsed = parse(comment.get('body'))
    if parsed is None:
        return {'status': 'REFUSED', 'reason': 'write exactly `Add project <owner>/<repo>` (optionally `as <name>`)'}
    repo, name = parsed
    name = name or default_name(repo)
    known = projects.all_projects(registry)
    if any(p['repository'].lower() == repo.lower() for p in known.values()):
        return {'status': 'REFUSED', 'reason': f'{repo} is already registered'}
    if not projects.NAME.fullmatch(name) or name in known:
        return {'status': 'REFUSED', 'reason': f'`{name}` is not a free project name; add `as <name>` (3-40 lowercase letters, digits, hyphens)'}
    data = github.get(f'/repos/{repo}')
    if not isinstance(data, dict) or type(data.get('id')) is not int:
        return {'status': 'NEEDS_ACCESS', 'repository': repo,
                'reason': "the Factory's project token cannot read it"}
    if data.get('archived'):
        return {'status': 'REFUSED', 'reason': f'{repo} is archived'}
    repo = data.get('full_name', repo)
    owner = repo.split('/')[0].lower()
    installs = {p['installation_id'] for p in known.values() if p['repository'].split('/')[0].lower() == owner}
    if len(installs) != 1:
        return {'status': 'REFUSED', 'reason': f'no registered project shares the owner `{owner}`, so the source app installation is unknown; register the first project of a new owner by hand'}
    profile, reason = profile_for(github, repo)
    if profile is None:
        return {'status': 'REFUSED', 'reason': f'{repo} cannot be checked: {reason}'}
    record = {'kind': 'factory_project_v1', 'name': name, 'repository': repo, 'repository_id': data['id'],
              'installation_id': installs.pop(), 'check_profile': profile}
    path = Path(registry) / f'{name}.json'
    with path.open('x') as handle:
        handle.write(json.dumps(record, indent=2) + '\n')
    try:
        projects.all_projects(registry)  # The whole registry must still be valid (e.g. no name prefixes).
    except ValueError as error:
        path.unlink()
        return {'status': 'REFUSED', 'reason': str(error)}
    workflows = github.get(f'/repos/{repo}/contents/.github/workflows')
    has_ci = isinstance(workflows, list) and any(
        str(w.get('name', '')).endswith(('.yml', '.yaml')) for w in workflows if isinstance(w, dict))
    return {'status': 'REGISTERED', 'record': record, 'private': bool(data.get('private')), 'has_ci': has_ci}


def reply(result, pull_url=None):
    if result['status'] == 'REGISTERED':
        record = result['record']
        return '\n'.join([
            f"Drafted project `{record['name']}` for `{record['repository']}` (check profile "
            f"`{record['check_profile']}`)" + (f': {pull_url}' if pull_url else '.'), '',
            'Before merging it, give the Factory access to the repository (GitHub settings, once):',
            "1. **Source app:** Settings > Applications > Installed GitHub Apps > the Factory's source app > "
            f"Configure > Repository access > add `{record['repository']}` > Save.",
            "2. **Project token** (secret `FACTORY_BONUS_LIBRARY_TOKEN`): Settings > Developer settings > "
            f"Fine-grained tokens > that token > Edit > Repository access > add `{record['repository']}` > Update.",
            *([] if result.get('has_ci', True) else [
                "3. **CI:** the repository has no GitHub Actions workflow. The Factory merges only when at least one "
                "check is green, so add one that runs the tests on pull requests (for example `npm test`)."]),
            '', f"Then merge the pull request and comment `Plan for {record['name']}: <goal>`.",
        ]) + '\n'
    if result['status'] == 'NEEDS_ACCESS':
        return (f"Nothing registered: the Factory's project token cannot read `{result['repository']}`. "
                'Settings > Developer settings > Fine-grained tokens > the token saved as '
                f"`FACTORY_BONUS_LIBRARY_TOKEN` > Edit > Repository access > add `{result['repository']}` > Update, "
                'then comment the same `Add project` line again.\n')
    return f"Nothing registered: {result.get('reason', 'unknown reason')}.\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    run = sub.add_parser('run')
    run.add_argument('--event', required=True)
    run.add_argument('--registry', default=str(projects.REGISTRY))
    run.add_argument('--result', required=True)
    body = sub.add_parser('reply')
    body.add_argument('--result', required=True)
    body.add_argument('--pull-url')
    args = parser.parse_args(argv)
    if args.command == 'reply':
        print(reply(json.loads(Path(args.result).read_text()), args.pull_url), end='')
        return 0
    token = os.environ.pop('PROJECT_TOKEN', '').strip()
    result = onboard(json.loads(Path(args.event).read_text()), registry=args.registry, github=GitHub(token))
    token = None
    Path(args.result).write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k != 'private'}))
    return 0 if result['status'] == 'REGISTERED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
