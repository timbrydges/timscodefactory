"""Bonus Library release from an owner comment (the release-from-phone workflow).

  python scripts/release_from_comment.py --event EVENT.json --repo <bonus-library clone> \
      --audit-dir DIR --reply REPLY.md

The owner comments on any timscodefactory issue or pull request:
  * `Release plan`  - read-only: replies with what main's tip would ship, the database
    changes to apply first, and the exact text to comment to release it;
  * `Release <sha> to production` on the first line, optionally followed by
    `Migrations applied: <file.sql> ...` - runs release_bonus_library.release(),
    which keeps every gate (exact phrase, tip of main, each new migration named,
    APPROVE verdicts) and writes its write-once, digest-chained audit record.

  * `Rollback plan` - read-only: lists earlier audited releases with the exact text;
  * `Rollback to <sha> in production` - runs release_bonus_library.rollback() (an
    earlier audited release only; a fresh production build; never reverts SQL).

Only the owner's comments act (checked here and in the workflow). The comment is
read from the event file, never interpolated into a shell. Exit 0 = planned,
released or rolled back; 1 = stopped (the reply says why); 2 = not a release comment.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re

OWNER_ID = 214414801
PLAN = 'Release plan'
RELEASE = re.compile(r'Release ([0-9a-f]{40}) to production')
ROLLBACK_PLAN = 'Rollback plan'
ROLLBACK = re.compile(r'Rollback to ([0-9a-f]{40}) in production')
MIGRATIONS = re.compile(r'Migrations applied:((?:\s+[0-9A-Za-z_.-]+\.sql)+)\s*')
GATE_ERROR = 'ValueError: '  # Only the script's own gate messages are echoed in replies.

_spec = importlib.util.spec_from_file_location('release_bonus_library',
                                               Path(__file__).with_name('release_bonus_library.py'))
rel = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rel)


NOT_A_COMMAND = ('Nothing was done: that is not a release command. Comment exactly `Release plan` '
                 '(or `Rollback plan`); the reply gives the exact text to release (or roll back).')


def _project_command(body):
    spec = importlib.util.spec_from_file_location('release_project', Path(__file__).with_name('release_project.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.parse(body) is not None


def parse(body):
    """('plan',), ('release', approval, migrations) or None. Exact shapes only."""
    lines = [line.strip() for line in (body or '').strip().splitlines() if line.strip()]
    # The read-only plans accept any letter case; releases and rollbacks stay exact.
    if [line.lower() for line in lines] == [PLAN.lower()]:
        return ('plan',)
    if [line.lower() for line in lines] == [ROLLBACK_PLAN.lower()]:
        return ('rollback_plan',)
    if len(lines) == 1 and ROLLBACK.fullmatch(lines[0]):
        return ('rollback', lines[0])
    if not lines or not RELEASE.fullmatch(lines[0]) or len(lines) > 2:
        return None
    migrations = []
    if len(lines) == 2:
        found = MIGRATIONS.fullmatch(lines[1])
        if not found:
            return None
        migrations = found.group(1).split()
    return ('release', lines[0], migrations)


def release_text(sha, migrations):
    names = ' '.join(Path(m).name for m in migrations)
    return rel.phrase_for(sha) + (f'\nMigrations applied: {names}' if names else '')


def plan_reply(facts):
    sha, previous = facts['sha'], facts['previous_release']
    if previous == sha:
        return f'Bonus Library `{sha[:12]}` (tip of main) is already the production release. Nothing to release.'
    verdicts = facts['reviewer_verdicts']
    lines = ['**Bonus Library release plan** (read-only; nothing changed)', '',
             f'- Release: `{sha}` (tip of main): {facts["subject"][:120]}',
             f'- In production now: `{(previous or "unknown")[:12]}`',
             f'- Factory commits: {len(verdicts)}, '
             + ('all APPROVE' if all(v['verdict'] == 'APPROVE' for v in verdicts) else '**not all APPROVE: release will stop**')]
    if facts['migrations']:
        lines += ['', 'Database changes since the last release. Apply each in Supabase first:']
        lines += [f'- `{m}`' for m in facts['migrations']]
    lines += ['', 'To release, comment exactly:', '', '```', release_text(sha, facts['migrations']), '```']
    return '\n'.join(lines)


def release_reply(entry):
    sha, status = entry['sha'], entry['status']
    if status == 'RELEASED':
        deploy = entry['steps'].get('deploy', {})
        where = f" Deployment `{deploy.get('deployment')}`" + (f": https://{deploy['url']}" if deploy.get('url') else '')
        return (f'**Released** Bonus Library `{sha[:12]}` to production ({deploy.get("status")}).{where}. '
                f'Budget: {entry["steps"].get("budget")}; activation: {entry["steps"].get("activation")}. '
                'Audit record saved on the `factory-release-audit` branch.')
    error = entry.get('error', '')
    reason = error[len(GATE_ERROR):] if error.startswith(GATE_ERROR) else 'see the run log'
    return (f'**Release stopped**: {reason}. Steps already done are idempotent, so a corrected comment resumes safely. '
            'Comment `Release plan` for the current release text. Audit record saved on the `factory-release-audit` branch.')


def rollback_plan_reply(facts):
    current, targets = facts['current'], facts['targets']
    lines = ['**Bonus Library rollback plan** (read-only; nothing changed)', '',
             f'- In production now: `{(current or "unknown")[:12]}`']
    if not targets:
        return '\n'.join(lines + ['', 'No earlier audited release to roll back to.'])
    lines += ['', 'Earlier audited releases, newest first. To roll back, comment the line under one:']
    for target in targets:
        lines += ['', f'**`{target["sha"][:12]}`** released {target["timestamp"][:16]} UTC: {target["subject"][:100]}']
        if target['migrations_since']:
            lines.append('Database changes since then stay applied (rollback never reverts SQL): '
                         + ', '.join(f'`{Path(m).name}`' for m in target['migrations_since']))
        lines += ['```', rel.rollback_phrase_for(target['sha']), '```']
    lines += ['', 'To return to the latest version afterwards, comment `Release plan`.']
    return '\n'.join(lines)


def rollback_reply(entry):
    sha, status = entry['sha'], entry['status']
    if status == 'ROLLED_BACK':
        deploy = entry['steps'].get('deploy', {})
        where = f" Deployment `{deploy.get('deployment')}`" + (f": https://{deploy['url']}" if deploy.get('url') else '')
        kept = entry.get('migrations_not_reverted') or []
        return (f'**Rolled back** Bonus Library production to `{sha[:12]}` (was `{(entry.get("previous_release") or "?")[:12]}`).'
                f'{where}. The new build is live in a few minutes. '
                + (f'Database changes kept: {", ".join(Path(m).name for m in kept)}. ' if kept else '')
                + 'Audit record saved on the `factory-release-audit` branch. Comment `Release plan` to go forward again.')
    error = entry.get('error', '')
    reason = error[len(GATE_ERROR):] if error.startswith(GATE_ERROR) else 'see the run log'
    return (f'**Rollback stopped**: {reason}. Comment `Rollback plan` for the eligible versions. '
            'Audit record saved on the `factory-release-audit` branch.')


def handle(event, *, repo, audit_dir, db=None, vercel=None):
    """(exit code, reply markdown or None)."""
    comment = event.get('comment') or {}
    if (comment.get('user') or {}).get('id') != OWNER_ID:
        return 2, None
    parsed = parse(comment.get('body'))
    if parsed is None:
        if _project_command(comment.get('body')):
            return 2, None  # Another project's release (factory-project-release answers it).
        return 2, NOT_A_COMMAND
    db = db or rel.dynamodb()
    if parsed[0] == 'plan':
        try:
            return 0, plan_reply(rel.plan(repo=repo, db=db))
        except Exception as error:  # Read-only; report the type only.
            return 1, f'**Release plan failed** ({type(error).__name__}); see the run log.'
    if parsed[0] == 'rollback_plan':
        try:
            return 0, rollback_plan_reply(rel.rollback_plan(repo=repo, db=db, audit_dir=audit_dir))
        except Exception as error:  # Read-only; report the type only.
            return 1, f'**Rollback plan failed** ({type(error).__name__}); see the run log.'
    if parsed[0] == 'rollback':
        sha = ROLLBACK.fullmatch(parsed[1]).group(1)
        entry = rel.rollback(sha=sha, repo=repo, approval=parsed[1], db=db, vercel=vercel, audit_dir=audit_dir)
        return (0 if entry['status'] == 'ROLLED_BACK' else 1), rollback_reply(entry)
    _, approval, migrations = parsed
    sha = RELEASE.fullmatch(approval).group(1)
    entry = rel.release(sha=sha, repo=repo, approval=approval, migrations_applied=migrations,
                        db=db, vercel=vercel, audit_dir=audit_dir)
    return (0 if entry['status'] == 'RELEASED' else 1), release_reply(entry)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--event', required=True)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--audit-dir', required=True)
    parser.add_argument('--reply', required=True)
    args = parser.parse_args(argv)
    code, reply = handle(json.loads(Path(args.event).read_text()), repo=args.repo, audit_dir=args.audit_dir)
    if reply:
        Path(args.reply).write_text(reply + '\n')
    return code


if __name__ == '__main__':
    raise SystemExit(main())
