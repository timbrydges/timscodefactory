"""Runner drill: two-worker contention and crash/restart against a real state branch. No model calls.

  python scripts/runner_drill.py --remote URL --branch factory-drill/NAME --work DIR [--report FILE]

Runs the real cloud_runner + unattended_runner code with a fake batch (no keys,
no provider, no spend) against a throwaway branch on REMOTE:

  1. Contention: two worker processes clone the same state, start together and
     both try to reserve the budget for the same approved task. Exactly one push
     may win; the loser must stop before its batch, so the fake provider is
     called exactly once and the remote ledger holds one reservation.
  2. Crash: a worker reserves, marks the batch in flight and is SIGKILLed inside
     the batch. A fresh worker on the same state must not re-run the task: it
     reports the attempt for owner review, the reservation stays counted, and
     `Factory status` shows the interrupted run. Only the owner's reconciliation
     makes the task eligible again.

Exit 0 when every check passes; the JSON report lists each check.
"""
import argparse
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import functools
import json
import multiprocessing
import os
from pathlib import Path
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

import cloud_runner  # noqa: E402
import unattended_runner as unattended  # noqa: E402

DUMMY_KEYS = {'FACTORY_OPENAI_API_KEY': 'drill-not-a-key', 'FACTORY_ANTHROPIC_API_KEY': 'drill-not-a-key',
              'FACTORY_GOOGLE_API_KEY': 'drill-not-a-key'}


def git(*args, cwd=None):
    return subprocess.run(['git', *(['-C', str(cwd)] if cwd else []), '-c', 'user.name=Factory drill',
                           '-c', 'user.email=factory-drill@users.noreply.github.com', *args],
                          check=True, capture_output=True, text=True, timeout=120).stdout


def activation(now, reconciled=()):
    return {'kind': 'factory_cloud_activation_v1', 'approved_by': unattended.OWNER,
            'expires_at': (now + timedelta(days=7)).isoformat(), 'approved_since': '2026-01-01T00:00:00+00:00',
            'max_usd_per_day': '6.00', 'max_usd_per_month': '30.00', 'max_attempts_per_run': 1,
            'publish_approved': False, 'input_price': '1.00', 'output_price': '5.00',
            'reviewer_input_price': '4.00', 'reviewer_output_price': '20.00',
            'qa_input_price': '1.50', 'qa_output_price': '7.50', **({'reconciled': list(reconciled)} if reconciled else {})}


def pick_task():
    # The drill's stand-in clone is bonus-library's, so drill one of its tasks.
    tasks = [t for t in unattended.approved_tasks() if t.startswith('bonus-library-')]
    if not tasks:
        raise SystemExit('no approved task to drill with')
    return tasks[-1]


def fake_batch(calls, crash, args, env):
    """Stands in for run_owner_attempt: records the 'provider call', then returns or dies."""
    with open(calls, 'a') as handle:
        handle.write(json.dumps({'pid': os.getpid(), 'task': args[args.index('--task') + 1]}) + '\n')
    if crash:
        os.kill(os.getpid(), signal.SIGKILL)  # A worker lost mid-batch: no cleanup runs.
    return {'status': 'APPROVED_DRILL', 'spent_usd': '0.00'}


def worker(name, work, task, record, branch, crash=False, barrier=None, dry=False):
    """One runner: its own ephemeral root and state checkout, the real run() path."""
    work = Path(work)
    base = work / name
    cloud_runner.ACTIVATION = Path(record)
    now = datetime.now(timezone.utc)
    run_once = functools.partial(unattended.run_once, invoke=functools.partial(fake_batch, work / 'calls.log', crash))
    if barrier is not None:
        barrier.wait(timeout=60)
    try:
        result = cloud_runner.run(base / 'root', base / 'state', work / 'bonus', now=now, env=dict(DUMMY_KEYS),
                                  approved=[task], run_once=run_once, dry=dry, state_branch=branch)
    except subprocess.CalledProcessError as error:
        result = {'status': 'PERSIST_REJECTED', 'command': ' '.join(error.cmd[3:5])}
    (base / 'result.json').write_text(json.dumps(result, default=str))
    return result


def checkout(remote, branch, work, name):
    base = Path(work) / name
    base.mkdir(parents=True)
    git('clone', '-q', '--branch', branch, '--single-branch', remote, str(base / 'state'))
    return base


def remote_state(remote, branch, work, label):
    target = Path(work) / ('inspect-' + label)
    git('clone', '-q', '--branch', branch, '--single-branch', remote, str(target))
    ledger = json.loads((target / unattended.LEDGER).read_text()) if (target / unattended.LEDGER).is_file() else {}
    markers = sorted(p.name for p in (target / cloud_runner.INFLIGHT).glob('*.json')) \
        if (target / cloud_runner.INFLIGHT).is_dir() else []
    return target, ledger, markers


def drill(remote, branch, work):
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    task, now, checks = pick_task(), datetime.now(timezone.utc), []
    today = now.strftime('%Y-%m-%d')

    def check(name, ok, detail=''):
        checks.append({'check': name, 'ok': bool(ok), 'detail': str(detail)[:300]})

    # Throwaway state branch and an empty stand-in for bonus-library (no delivered heads).
    seed = work / 'seed'
    seed.mkdir()
    git('init', '-q', '-b', branch, str(seed))
    (seed / unattended.LEDGER).write_text('{}\n')
    git('add', '.', cwd=seed); git('commit', '-qm', 'Drill state', cwd=seed)
    git('push', '-q', remote, f'HEAD:refs/heads/{branch}', cwd=seed)
    git('init', '-q', '--bare', str(work / 'bonus.git'))
    git('clone', '-q', str(work / 'bonus.git'), str(work / 'bonus'))
    record = work / 'activation.json'
    record.write_text(json.dumps(activation(now)))
    calls = work / 'calls.log'

    # 1. Contention: both clone the same state, then start together.
    for name in ('worker-a', 'worker-b'):
        checkout(remote, branch, work, name)
    context = multiprocessing.get_context('fork')
    barrier = context.Barrier(2)
    procs = [context.Process(target=worker, args=(name, work, task, record, branch), kwargs={'barrier': barrier})
             for name in ('worker-a', 'worker-b')]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(300)
    results = [json.loads((work / n / 'result.json').read_text()) for n in ('worker-a', 'worker-b')]
    statuses = sorted(r['status'] for r in results)
    made = calls.read_text().splitlines() if calls.is_file() else []
    check('contention: one worker ran, the other was refused at the state push',
          statuses == ['PERSIST_REJECTED', 'RAN'], statuses)
    check('contention: the provider stand-in was called exactly once', len(made) == 1, len(made))
    _, ledger, markers = remote_state(remote, branch, work, 'contention')
    check('contention: remote ledger shows the settled spend, no in-flight marker',
          Decimal(ledger.get(today, '0')) == 0 and markers == [], (ledger, markers))

    # 2. Crash: reserve, mark in flight, die inside the batch.
    calls.unlink(missing_ok=True)
    checkout(remote, branch, work, 'worker-c')
    proc = context.Process(target=worker, args=('worker-c', work, task, record, branch), kwargs={'crash': True})
    proc.start(); proc.join(300)
    check('crash: the worker died inside its batch (SIGKILL)', proc.exitcode == -signal.SIGKILL, proc.exitcode)
    inspect, ledger, markers = remote_state(remote, branch, work, 'crash')
    check('crash: the reservation stayed counted on the remote ledger', Decimal(ledger.get(today, '0')) > 0, ledger)
    check('crash: the in-flight marker was durable before the batch', markers == [f'{task}.json'], markers)
    marker = json.loads((inspect / cloud_runner.INFLIGHT / f'{task}.json').read_text()) if markers else {}

    checkout(remote, branch, work, 'worker-d')
    restart = worker('worker-d', work, task, record, branch)
    check('restart: a fresh worker does not re-run the interrupted task',
          restart.get('status') == 'NOTHING_TO_RUN' and restart.get('needs_owner_review') == [marker.get('first_attempt')],
          restart)
    made = calls.read_text().splitlines() if calls.is_file() else []
    check('restart: no further provider call (only the crashed one)', len(made) == 1, len(made))
    import owner_controls
    report = owner_controls.status_report(activation=activation(now), ledger=ledger, control={'paused': False},
                                          state_dir=inspect, approved=[task], approved_at=lambda t: now,
                                          drafts=0, now=now)
    check('status: Factory status names the interrupted run', '**Interrupted runs**' in report
          and str(marker.get('first_attempt')) in report, '')

    record.write_text(json.dumps(activation(now, reconciled=[marker.get('first_attempt')])))
    checkout(remote, branch, work, 'worker-e')
    reconciled = worker('worker-e', work, task, record, branch, dry=True)
    check("reconcile: only the owner's reconciliation makes it eligible again",
          reconciled.get('status') == 'READY' and reconciled.get('tasks') == [task], reconciled)
    return {'task': task, 'branch': branch, 'passed': all(c['ok'] for c in checks), 'checks': checks}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--remote', required=True)
    parser.add_argument('--branch', required=True)
    parser.add_argument('--work', required=True)
    parser.add_argument('--report')
    args = parser.parse_args(argv)
    if not args.branch.startswith('factory-drill/') or args.branch == cloud_runner.STATE_BRANCH:
        raise SystemExit('the drill only writes factory-drill/ branches')
    result = drill(args.remote, args.branch, args.work)
    text = json.dumps(result, indent=2)
    print(text)
    if args.report:
        Path(args.report).write_text(text + '\n')
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
