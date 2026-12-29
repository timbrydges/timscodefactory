"""Owner-phrase production releases for any registered project hosted on Vercel.

  python scripts/release_project.py facts --event EVENT.json --repo CLONE --audit-dir DIR --out FACTS.json
  python scripts/release_project.py act --facts FACTS.json --audit-dir DIR --reply REPLY.md   (VERCEL_TOKEN)

Owner comments (Bonus Library keeps its own `Release plan` workflow):
  * `Release plan for <project>` / `Rollback plan for <project>` - read-only;
  * `Release <project> <sha> to production` (optionally a second line
    `Migrations applied: <file.sql> ...`);
  * `Rollback <project> to <sha> in production` - an earlier audited release only.

`facts` reads the project's main clone and its audit records (no secrets beyond the
clone); `act` checks every gate again (exact phrase, tip of main, each new Supabase
migration named, every Factory commit APPROVE, rollback target earlier-audited and on
main), finds the Vercel project linked to the registered repository id (exactly one,
else it stops), deploys exactly that commit to production unless it is already READY,
and writes a write-once, digest-chained audit record. It never merges, edits code or
applies SQL.
"""
import argparse
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from factory_runtime import projects  # noqa: E402

_spec = importlib.util.spec_from_file_location('release_bonus_library', Path(__file__).with_name('release_bonus_library.py'))
rel = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rel)

OWNER_ID = 214414801
NAME = r'([a-z][a-z0-9-]{1,38}[a-z0-9])'
PLAN = re.compile(rf'release plan for {NAME}', re.I)
ROLLBACK_PLAN = re.compile(rf'rollback plan for {NAME}', re.I)
RELEASE = re.compile(rf'Release {NAME} ([0-9a-f]{{40}}) to production')
ROLLBACK = re.compile(rf'Rollback {NAME} to ([0-9a-f]{{40}}) in production')
MIGRATIONS = re.compile(r'Migrations applied:((?:\s+[0-9A-Za-z_.-]+\.sql)+)\s*')
TEAM = rel.TEAM


def phrase_for(name, sha):
    return f'Release {name} {sha} to production'


def rollback_phrase_for(name, sha):
    return f'Rollback {name} to {sha} in production'


def parse(body):
    """(command, project name, approval line or None, migrations) for a project command, else None."""
    lines = [line.strip() for line in (body or '').strip().splitlines() if line.strip()]
    if not lines:
        return None
    for pattern, command in ((PLAN, 'plan'), (ROLLBACK_PLAN, 'rollback_plan')):
        found = pattern.fullmatch(lines[0])
        if found and len(lines) == 1:
            return command, found.group(1).lower(), None, []
    found = ROLLBACK.fullmatch(lines[0])
    if found and len(lines) == 1:
        return 'rollback', found.group(1), lines[0], []
    found = RELEASE.fullmatch(lines[0])
    if not found or len(lines) > 2:
        return None
    migrations = []
    if len(lines) == 2:
        extra = MIGRATIONS.fullmatch(lines[1])
        if not extra:
            return None
        migrations = extra.group(1).split()
    return 'release', found.group(1), lines[0], migrations


def project_audit(audit_dir, name):
    return Path(audit_dir) / 'projects' / name


def facts(event, *, repo, audit_dir, registry=None):
    comment = event.get('comment') or {}
    if (comment.get('user') or {}).get('id') != OWNER_ID:
        return {'status': 'IGNORED'}
    parsed = parse(comment.get('body'))
    if parsed is None:
        return {'status': 'IGNORED'}
    command, name, approval, migrations = parsed
    if name == 'bonus-library':
        return {'status': 'REFUSED', 'reason': 'Bonus Library uses `Release plan` and `Rollback plan`'}
    known = projects.all_projects(registry)
    if name not in known:
        return {'status': 'REFUSED', 'reason': f'`{name}` is not a registered project'}
    record = known[name]
    rel.git(repo, 'fetch', '-q', 'origin', 'main')
    tip = rel.git(repo, 'rev-parse', 'origin/main').strip()
    history = rel.released_history(project_audit(audit_dir, name))
    current = history[0]['sha'] if history else None
    result = {'status': 'OK', 'command': command, 'project': record, 'approval': approval,
              'migrations_applied': migrations, 'tip': tip, 'current': current,
              'history': [h['sha'] for h in history]}
    if command in ('plan', 'release'):
        added, verdicts = rel.span_facts(repo, current, tip)
        result.update(subject=rel.git(repo, 'log', '-1', '--format=%s', tip).strip(), migrations=added,
                      reviewer_verdicts=verdicts)
    elif command == 'rollback_plan':
        result['targets'] = [{**h, 'subject': rel.git(repo, 'log', '-1', '--format=%s', h['sha']).strip(),
                              'migrations_since': rel.span_facts(repo, h['sha'], current)[0]}
                             for h in history if h['sha'] != current][:5]
    else:
        target = ROLLBACK.fullmatch(approval).group(2)
        ancestor = subprocess.run(['git', '-C', str(repo), 'merge-base', '--is-ancestor', target, 'origin/main'],
                                  capture_output=True).returncode == 0
        result.update(target=target, target_on_main=ancestor,
                      migrations_not_reverted=(rel.span_facts(repo, target, current)[0] if current and ancestor else []))
    return result


class Vercel(rel.Vercel):
    def linked_project(self, repository_id):
        """The one Vercel project linked to this GitHub repository id; anything else stops."""
        found, cursor = [], ''
        for _ in range(10):
            page = self.call('GET', f'/v9/projects?teamId={TEAM}&limit=100' + (f'&from={cursor}' if cursor else ''))
            found += [p for p in page.get('projects', [])
                      if str((p.get('link') or {}).get('repoId')) == str(repository_id)]
            cursor = (page.get('pagination') or {}).get('next')
            if not cursor:
                break
        if len(found) != 1:
            raise ValueError(f'expected exactly one Vercel project linked to this repository, found {len(found)} '
                             '(import it in Vercel from GitHub first)')
        return found[0]

    def ready_for(self, project_id, sha):
        found = self.call('GET', f'/v6/deployments?projectId={project_id}&teamId={TEAM}&target=production&limit=20')
        return [d for d in found.get('deployments', [])
                if d.get('meta', {}).get('githubCommitSha') == sha and d.get('state') == 'READY']

    def deploy_project(self, project, record, sha):
        org, repo = record['repository'].split('/')
        return self.call('POST', f'/v13/deployments?forceNew=1&teamId={TEAM}',
                         {'name': project['name'], 'project': project['id'], 'target': 'production',
                          'gitSource': {'type': 'github', 'org': org, 'repo': repo, 'ref': 'main', 'sha': sha}})


def _deploy(vercel, record, sha, steps):
    linked = vercel.linked_project(record['repository_id'])
    steps['vercel_project'] = linked.get('name')
    ready = vercel.ready_for(linked['id'], sha)
    if ready:
        steps['deploy'] = {'status': 'ALREADY_READY', 'deployment': ready[0].get('uid') or ready[0].get('id')}
    else:
        created = vercel.deploy_project(linked, record, sha)
        steps['deploy'] = {'status': 'CREATED', 'deployment': created.get('id'), 'url': created.get('url')}


def act(found, *, audit_dir, vercel=None, now=None):
    """(exit code, reply markdown or None). Every gate is checked here, before any write."""
    if found.get('status') == 'IGNORED':
        return 2, None
    if found.get('status') != 'OK':
        return 1, f"Nothing released: {found.get('reason', 'unknown reason')}."
    record, command, name = found['project'], found['command'], found['project']['name']
    if command == 'plan':
        return 0, plan_reply(found)
    if command == 'rollback_plan':
        return 0, rollback_plan_reply(found)
    now = now or datetime.now(timezone.utc)
    sha = found['target'] if command == 'rollback' else RELEASE.fullmatch(found['approval']).group(2)
    entry = {'kind': 'factory_project_release_audit_v1', 'project': name, 'repository': record['repository'],
             'timestamp': now.isoformat(), 'branch': 'main', 'sha': sha, 'dry_run': False,
             'previous_release': found['current'], 'steps': {}, **({'rollback': True} if command == 'rollback' else {})}
    try:
        if command == 'release':
            if found['approval'] != phrase_for(name, sha):
                raise ValueError(f'the exact phrase is required: "{phrase_for(name, sha)}"')
            if sha != found['tip']:
                raise ValueError(f'the release must be the tip of {name} main (`{found["tip"][:12]}`)')
            named = set(found['migrations_applied'])
            missing = [m for m in found['migrations'] if Path(m).name not in named]
            if missing:
                raise ValueError('apply and confirm these migrations first: ' + ', '.join(missing))
            if any(v['verdict'] != 'APPROVE' for v in found['reviewer_verdicts']):
                raise ValueError('a released Factory commit lacks an APPROVE verdict')
            entry.update(migrations=found['migrations'], reviewer_verdicts=found['reviewer_verdicts'])
        else:
            if found['approval'] != rollback_phrase_for(name, sha):
                raise ValueError(f'the exact phrase is required: "{rollback_phrase_for(name, sha)}"')
            if sha == found['current']:
                raise ValueError('that commit is already the production release')
            if sha not in found['history']:
                raise ValueError('rollback target must be an earlier audited production release')
            if not found['target_on_main']:
                raise ValueError(f'rollback target is not on {name} main')
            entry['migrations_not_reverted'] = found['migrations_not_reverted']
        vercel = vercel or Vercel(os.environ.get('VERCEL_TOKEN', ''))
        _deploy(vercel, record, sha, entry['steps'])
        entry['status'] = 'ROLLED_BACK' if command == 'rollback' else 'RELEASED'
    except Exception as error:
        entry['status'] = 'STOPPED'
        entry['error'] = f'{type(error).__name__}: {str(error)[:300]}'
    rel.write_audit(entry, project_audit(audit_dir, name))
    return (0 if entry['status'] in ('RELEASED', 'ROLLED_BACK') else 1), act_reply(entry)


def plan_reply(found):
    name, sha, current = found['project']['name'], found['tip'], found['current']
    if current == sha:
        return f'`{name}` `{sha[:12]}` (tip of main) is already the production release. Nothing to release.'
    verdicts = found['reviewer_verdicts']
    lines = [f'**{name} release plan** (read-only; nothing changed)', '',
             f'- Release: `{sha}` (tip of main): {found["subject"][:120]}',
             f'- In production now: `{(current or "none (first Factory release)")[:40]}`',
             f'- Factory commits: {len(verdicts)}, '
             + ('all APPROVE' if all(v['verdict'] == 'APPROVE' for v in verdicts) else '**not all APPROVE: release will stop**')]
    if found['migrations']:
        lines += ['', 'Database changes since the last release. Apply each in Supabase first:']
        lines += [f'- `{m}`' for m in found['migrations']]
    names = ' '.join(Path(m).name for m in found['migrations'])
    text = phrase_for(name, sha) + (f'\nMigrations applied: {names}' if names else '')
    lines += ['', 'To release, comment exactly:', '', '```', text, '```']
    return '\n'.join(lines)


def rollback_plan_reply(found):
    name, current, targets = found['project']['name'], found['current'], found['targets']
    lines = [f'**{name} rollback plan** (read-only; nothing changed)', '',
             f'- In production now: `{(current or "unknown")[:12]}`']
    if not targets:
        return '\n'.join(lines + ['', 'No earlier audited release to roll back to.'])
    lines += ['', 'Earlier audited releases, newest first. To roll back, comment the line under one:']
    for target in targets:
        lines += ['', f'**`{target["sha"][:12]}`** released {target["timestamp"][:16]} UTC: {target["subject"][:100]}']
        if target['migrations_since']:
            lines.append('Database changes since then stay applied (rollback never reverts SQL): '
                         + ', '.join(f'`{Path(m).name}`' for m in target['migrations_since']))
        lines += ['```', rollback_phrase_for(name, target['sha']), '```']
    return '\n'.join(lines)


def act_reply(entry):
    name, sha, status = entry['project'], entry['sha'], entry['status']
    if status in ('RELEASED', 'ROLLED_BACK'):
        deploy = entry['steps'].get('deploy', {})
        where = f" Deployment `{deploy.get('deployment')}`" + (f": https://{deploy['url']}" if deploy.get('url') else '')
        verb = 'Rolled back' if status == 'ROLLED_BACK' else 'Released'
        return (f"**{verb}** `{name}` `{sha[:12]}` to production ({deploy.get('status')}, Vercel project "
                f"`{entry['steps'].get('vercel_project')}`).{where}. Audit record saved on the `factory-release-audit` branch.")
    error = entry.get('error', '')
    reason = error[len('ValueError: '):] if error.startswith('ValueError: ') else 'see the run log'
    return (f'**Stopped**: {reason}. Nothing was deployed. Comment `Release plan for {name}` for the current text. '
            'Audit record saved on the `factory-release-audit` branch.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    one = sub.add_parser('facts')
    one.add_argument('--event', required=True)
    one.add_argument('--repo', required=True)
    one.add_argument('--audit-dir', required=True)
    one.add_argument('--out', required=True)
    two = sub.add_parser('act')
    two.add_argument('--facts', required=True)
    two.add_argument('--audit-dir', required=True)
    two.add_argument('--reply', required=True)
    sub.add_parser('target').add_argument('--event', required=True)
    args = parser.parse_args(argv)
    if args.command == 'target':
        event = json.loads(Path(args.event).read_text())
        parsed = parse((event.get('comment') or {}).get('body'))
        known = projects.all_projects()
        if parsed and parsed[1] in known and parsed[1] != 'bonus-library':
            print(known[parsed[1]]['repository'])
        return 0
    if args.command == 'facts':
        found = facts(json.loads(Path(args.event).read_text()), repo=args.repo, audit_dir=args.audit_dir)
        Path(args.out).write_text(json.dumps(found, indent=2) + '\n')
        return 0
    code, reply = act(json.loads(Path(args.facts).read_text()), audit_dir=args.audit_dir)
    if reply:
        Path(args.reply).write_text(reply + '\n')
    return code


if __name__ == '__main__':
    raise SystemExit(main())
