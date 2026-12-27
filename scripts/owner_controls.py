"""Owner controls by comment: `Factory status`, `Pause factory`, `Resume factory`.

  python scripts/owner_controls.py command --event EVENT.json
      Prints the owner's command (status, pause or resume) or exits 1.

  python scripts/owner_controls.py apply --event EVENT.json --control-dir DIR
      For pause/resume: writes DIR/control.json (the commit on the
      factory-owner-controls branch is the audit record). Prints the reply.

  python scripts/owner_controls.py status --state-dir DIR [--control FILE] [--drafts N]
      Prints a read-only status report: pause state, the owner's caps and spend,
      approved tasks not yet run, attempts waiting for the owner's review and the
      latest attempt outcomes. Reads no secrets and spends nothing.

Only a newly created comment from the owner's own account (id 214414801) whose
whole text is one of the commands counts. Pause stops new cloud runs; a run that
already started finishes. A control file that cannot be read counts as paused.
"""
import argparse
from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

OWNER_GITHUB_ID = 214414801
REPOSITORY = 'timbrydges/timscodefactory'
COMMANDS = {'factory status': 'status', 'pause factory': 'pause', 'resume factory': 'resume'}
CONTROL = 'control.json'
CONTROL_BRANCH = 'factory-owner-controls'
KIND = 'factory_owner_control_v1'


def command_from_event(event):
    """Return 'status', 'pause' or 'resume' for an owner command comment, or raise ValueError."""
    if event.get('action') != 'created':
        raise ValueError('only newly created comments count')
    comment = event.get('comment') or {}
    user = comment.get('user') or {}
    if type(user.get('id')) is not int or user['id'] != OWNER_GITHUB_ID or user.get('type') != 'User':
        raise ValueError("only the owner's own account may control the Factory")
    if (event.get('repository') or {}).get('full_name') != REPOSITORY:
        raise ValueError('commands are taken only in this repository')
    body = comment.get('body')
    command = COMMANDS.get(' '.join(body.split()).lower()) if type(body) is str else None
    if command is None:
        raise ValueError('the comment must be exactly one owner command')
    return command


def read_control(path):
    """{'paused': bool, ...}. Missing means running; unreadable or malformed means paused."""
    path = Path(path) if path else None
    if path is None or not path.exists():
        return {'paused': False}
    try:
        record = json.loads(path.read_text())
        if record.get('kind') != KIND or type(record.get('paused')) is not bool:
            raise ValueError
        return record
    except (OSError, ValueError, AttributeError):
        return {'paused': True, 'reason': 'unreadable control record (fail-closed)'}


def apply(command, event, control_dir, now=None):
    if command not in ('pause', 'resume'):
        raise ValueError('only pause and resume change the control record')
    now = now or datetime.now(timezone.utc)
    record = {'kind': KIND, 'paused': command == 'pause', 'by': 'tim_brydges',
              'at': now.isoformat(timespec='seconds'),
              'comment_url': str((event.get('comment') or {}).get('html_url', ''))[:300]}
    Path(control_dir, CONTROL).write_text(json.dumps(record, indent=2) + '\n')
    if record['paused']:
        return ('**Factory paused.** No new cloud runs start until you comment `Resume factory`. '
                'A run already in progress finishes. Audit: `%s` branch.' % CONTROL_BRANCH)
    return ('**Factory resumed.** The next scheduled or triggered cloud run proceeds within your caps. '
            'Audit: `%s` branch.' % CONTROL_BRANCH)


def recent_attempts(state_dir, limit=5, run=subprocess.run):
    """Attempt ids, newest first, from the state branch history (falls back to name order)."""
    state = Path(state_dir)
    out = run(['git', '-C', str(state), 'log', '--format=', '--name-only', '--', 'results'],
              capture_output=True, text=True, check=False).stdout if (state / '.git').exists() else ''
    seen = []
    for line in out.splitlines():
        name = Path(line.strip()).stem
        if line.strip().endswith('.json') and name not in seen and (state / 'results' / (name + '.json')).is_file():
            seen.append(name)
    if not seen and (state / 'results').is_dir():
        seen = sorted((p.stem for p in (state / 'results').glob('*.json')), reverse=True)
    return seen[:limit]


def _result(state_dir, attempt):
    try:
        data = json.loads(Path(state_dir, 'results', attempt + '.json').read_text())
    except (OSError, ValueError):
        return {'status': 'UNREADABLE', 'detail': '', 'cost': ''}
    outcome = data.get('outcome') or {}
    inner = outcome.get('result') or {}
    detail = inner.get('failure_code') or inner.get('phase') or ''
    return {'status': inner.get('status') or outcome.get('status') or 'UNKNOWN',
            'outer': outcome.get('status'), 'detail': str(detail)[:60],
            'cost': _money(data.get('total_cost_usd'))}


def _money(value):
    try:
        return '%.4f' % Decimal(str(value))
    except ArithmeticError:
        return ''


def status_report(*, activation, ledger, control, state_dir, approved, approved_at, drafts, now=None,
                  run=subprocess.run):
    import cloud_runner
    now = now or datetime.now(timezone.utc)
    lines = ['**Factory status** (%s UTC)' % now.strftime('%Y-%m-%d %H:%M'), '']
    if control.get('paused'):
        lines.append('- State: **PAUSED**%s. Comment `Resume factory` to continue.'
                     % (' (%s)' % control['reason'] if control.get('reason') else
                        ' since %s' % control.get('at', '?')))
    elif activation is None:
        lines.append('- State: **OFF**: no valid cloud activation record on main (missing, invalid or expired).')
    else:
        lines.append('- State: **RUNNING** (scheduled every 3 hours and on merges).')
    today = Decimal(ledger.get(now.strftime('%Y-%m-%d'), '0'))
    month = cloud_runner.month_spent(ledger, now)
    if activation is not None:
        expires = cloud_runner._time(activation['expires_at'])
        lines.append('- Spend: today US$%.2f of %s; this month US$%.2f of %s.'
                     % (today, activation['max_usd_per_day'], month, activation['max_usd_per_month']))
        days = (expires - now).days
        lines.append('- Activation expires %s (%d day%s)%s.' % (expires.date(), days, '' if days == 1 else 's',
                     ': renew it soon' if days < 7 else ''))
        lines.append('- Auto-merge: %s.' % ('on (gated Factory PRs merge into each project\'s main; you release)'
                                            if activation.get('auto_merge') else 'off (you merge each Factory PR)'))
    else:
        lines.append('- Spend: today US$%.2f; this month US$%.2f.' % (today, month))
    attempts = {}
    results_dir = Path(state_dir, 'results')
    for path in sorted(results_dir.glob('*.json')) if results_dir.is_dir() else ():
        attempts[path.stem] = _result(state_dir, path.stem)['outer']
    reconciled = (activation or {}).get('reconciled', [])
    retired = set((activation or {}).get('retired', []))
    approved = [t for t in approved if t not in retired]
    since = cloud_runner._time(activation['approved_since']) if activation else None
    waiting = sorted(a for t in approved for a in cloud_runner.unresolved(t, attempts, reconciled))
    interrupted = cloud_runner.interrupted_attempts(
        cloud_runner.StateBranch(state_dir, state_dir).interrupted(), reconciled)
    interrupted = {t: a for t, a in interrupted.items() if t not in retired}
    queued = []
    for task in approved:
        from factory_runtime import projects
        prefix = projects.attempt_prefix(task) + '-'
        when = approved_at(task)
        if since and when and when >= since and task not in interrupted and not any(a.startswith(prefix) for a in attempts):
            queued.append(task)
    lines.append('- Approved, not yet run: %s.' % (', '.join('`%s`' % t for t in queued) or 'none'))
    lines.append('- Drafts waiting for your approval: %s.' % (drafts if drafts is not None else 'unknown'))
    lines.append('- Attempts waiting for your review: %s.' % (', '.join('`%s`' % a for a in waiting) or 'none'))
    if interrupted:
        lines.append('- **Interrupted runs** (a worker stopped mid-batch; outcome unknown, never re-run '
                     'automatically): %s. Check provider usage, then add the attempt id to `reconciled`.'
                     % ', '.join('`%s` (`%s`)' % (t, a) for t, a in sorted(interrupted.items())))
    if retired:
        lines.append('- Retired tasks (never run): %d.' % len(retired))
    recent = recent_attempts(state_dir, run=run)
    if recent:
        lines += ['', '| Latest attempts | Outcome | Reason | Cost (US$) |', '| --- | --- | --- | --- |']
        for attempt in recent:
            r = _result(state_dir, attempt)
            lines.append('| `%s` | %s | %s | %s |' % (attempt, r['status'], r['detail'] or '-', r['cost'] or '-'))
    lines += ['', 'Commands: `Factory status`, `Pause factory`, `Resume factory`.']
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('action', choices=('command', 'apply', 'status'))
    parser.add_argument('--event')
    parser.add_argument('--control-dir')
    parser.add_argument('--control')
    parser.add_argument('--state-dir')
    parser.add_argument('--drafts', type=int)
    args = parser.parse_args(argv)
    if args.action in ('command', 'apply'):
        event = json.loads(Path(args.event).read_text())
        try:
            command = command_from_event(event)
        except ValueError as error:
            print(error, file=sys.stderr)
            return 1
        print(command if args.action == 'command' else apply(command, event, args.control_dir))
        return 0
    import cloud_runner
    import unattended_runner
    now = datetime.now(timezone.utc)
    ledger_path = Path(args.state_dir, unattended_runner.LEDGER)
    ledger = json.loads(ledger_path.read_text()) if ledger_path.is_file() else {}
    try:
        activation = cloud_runner.read_cloud_activation(cloud_runner.ACTIVATION, now)
    except (ValueError, KeyError):
        activation = None
    print(status_report(activation=activation, ledger=ledger, control=read_control(args.control),
                        state_dir=args.state_dir, approved=unattended_runner.approved_tasks(),
                        approved_at=cloud_runner.approval_time, drafts=args.drafts, now=now))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
