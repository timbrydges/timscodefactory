"""Cloud runner: run owner-approved Factory tasks on GitHub Actions, no PC needed.

  python scripts/cloud_runner.py source-config --runner-root DIR --key-path PEM --attempt-parent DIR
      Writes bonus-source-fetch.json from the workflow's repository variables.

  python scripts/cloud_runner.py run --runner-root DIR --state-dir DIR --bonus-main DIR
      Does nothing unless factory/runner/cloud-activation.json (merged to main by
      the owner) exists and is unexpired. Otherwise picks owner-approved tasks
      whose approval landed on or after the record's ``approved_since`` and that
      are not already delivered (a ``factory/<task>-NNN`` branch exists or the
      task's acceptance test is on bonus-library main), then runs them through
      unattended_runner.run_once within the daily and monthly caps. Each batch's
      limit is reserved in the ledger and pushed to the ``factory-runner-state``
      branch before any paid call; if that push fails, nothing is spent.

The activation record is the owner's switch. Example:

  {"kind": "factory_cloud_activation_v1", "approved_by": "tim_brydges",
   "expires_at": "2027-01-08T00:00:00+00:00", "approved_since": "2026-12-09T00:00:00+00:00",
   "max_usd_per_day": "6.00", "max_usd_per_month": "30.00", "max_attempts_per_run": 3,
   "publish_approved": true, "input_price": "1.00", "output_price": "5.00",
   "reviewer_input_price": "4.00", "reviewer_output_price": "20.00",
   "qa_input_price": "1.50", "qa_output_price": "7.50"}

The owner's `Pause factory` comment (control.json on the factory-owner-controls
branch, passed as --control) stops new runs before any check or spend.

It never releases or deploys; merging is scripts/auto_merge.py's, behind the owner's switch.
"""
import argparse
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

import unattended_runner as unattended  # noqa: E402
from factory_runtime import projects  # noqa: E402

ACTIVATION = ROOT / 'factory' / 'runner' / 'cloud-activation.json'
STATE_BRANCH = 'factory-runner-state'
INFLIGHT = 'inflight'  # <task>.json while a batch runs; left behind only by a crash.
FIELDS = {'kind', 'approved_by', 'expires_at', 'approved_since', 'max_usd_per_day', 'max_usd_per_month',
          'max_attempts_per_run', 'publish_approved', 'input_price', 'output_price'}
OPTIONAL = {'reconciled', 'retired', 'auto_merge'}
# reconciled: attempt ids the owner has reviewed; their task may run again.
# retired: task ids the owner has withdrawn (e.g. superseded by a delivered successor); they never run.
# auto_merge: true lets scripts/auto_merge.py merge fully gated Factory PRs into bonus-library main
# (never production: release stays the owner's phrase). Absent or false: the owner merges.
DEFINITE = {'TICK_COMPLETED', 'REJECTED', 'STOPPED'}
RESULT = re.compile(r'[a-z0-9-]{1,80}-[0-9]{3}\.json')
MAX_MONTH = Decimal(100)
SOURCE_REPOSITORY, SOURCE_REPOSITORY_ID = 'timbrydges/bonus-library', 1375052827
DEFAULT_INSTALLATION_ID = 173585570


def _time(value):
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise ValueError('timestamps need a time zone')
    return moment


def read_cloud_activation(path, now):
    path = Path(path)
    if not path.is_file():
        return None
    record = json.loads(path.read_bytes())
    if type(record) is not dict or not FIELDS <= set(record) <= FIELDS | OPTIONAL | unattended.OPTIONAL:
        raise ValueError('cloud activation record has unexpected fields')
    if record['kind'] != 'factory_cloud_activation_v1' or record['approved_by'] != unattended.OWNER:
        raise ValueError("cloud activation must be the owner's record")
    _time(record['approved_since'])
    reconciled = record.get('reconciled', [])
    if type(reconciled) is not list or any(type(a) is not str or not RESULT.fullmatch(a + '.json') for a in reconciled):
        raise ValueError('reconciled must list attempt ids')
    retired = record.get('retired', [])
    if type(retired) is not list or any(type(t) is not str or not re.fullmatch(projects.task_pattern(), t)
                                        for t in retired):
        raise ValueError('retired must list task ids')
    if type(record.get('auto_merge', False)) is not bool:
        raise ValueError('auto_merge must be true or false')
    month = unattended._money(record['max_usd_per_month'], Decimal(0), MAX_MONTH)
    if unattended._money(record['max_usd_per_day'], Decimal(0), Decimal(20)) > month:
        raise ValueError('daily cap cannot exceed the monthly cap')
    # The shared rules (expiry within 31 days, attempts, prices, publish flag) apply unchanged.
    _check_shared(record, now)
    return record


def _check_shared(record, now):
    shared = {k: v for k, v in record.items()
              if k not in ('approved_since', 'max_usd_per_month', 'reconciled', 'retired', 'auto_merge')}
    shared.update(kind='factory_unattended_activation_v1', tasks=['bonus-library-check'],
                  key_source='environment')
    return unattended_record_valid(shared, now)


def unattended_record_valid(record, now):
    """Validate with unattended_runner's own reader, so both modes share one rule set."""
    import tempfile
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / unattended.ACTIVATION).write_text(json.dumps(record))
        return unattended.read_activation(folder, now)


def month_spent(ledger, now):
    prefix = now.strftime('%Y-%m-')
    return sum((Decimal(v) for k, v in ledger.items() if k.startswith(prefix)), Decimal(0))


def approval_time(task, run=subprocess.run):
    """Commit time of the latest change to the task's intake record on this checkout.

    A task approved under an owner-approved plan is written into this checkout only;
    its approval time is when the plan approval reached main.
    """
    try:
        record = json.loads((ROOT / 'factory' / 'projects' / task / 'intake.json').read_bytes())
    except (OSError, ValueError):
        record = None
    if isinstance(record, dict) and record.get('plan_approval'):
        import plan_approval
        when = plan_approval.approval_time(record, run)
        return _time(when) if when else None
    out = run(['git', '-C', str(ROOT), 'log', '-1', '--format=%cI', '--',
               f'factory/projects/{task}/intake.json'], capture_output=True, text=True, check=True).stdout.strip()
    return _time(out) if out else None


def delivered(task, heads, bonus_main):
    """A published approved attempt branch exists, or the acceptance test is on main."""
    from factory_runtime.task_intake import acceptance_path
    prefix = re.escape(projects.attempt_prefix(task))
    branch = re.compile(rf'refs/heads/factory/{prefix}-[0-9]{{3}}')
    return any(branch.fullmatch(h) for h in heads) or (Path(bonus_main) / acceptance_path(task)).is_file()


def remote_heads(bonus_main, run=subprocess.run):
    out = run(['git', '-C', str(bonus_main), 'ls-remote', '--heads', 'origin', 'refs/heads/factory/*'],
              capture_output=True, text=True, check=True).stdout
    return [line.split('\t', 1)[1] for line in out.splitlines() if '\t' in line]


def unresolved(task, results, reconciled=()):
    """Attempt ids for this task whose outcome is not definite and not yet reconciled.

    An uncertain outcome is never retried automatically: the owner reviews it and
    lists the attempt under ``reconciled`` in the activation record.
    """
    prefix = re.escape(projects.attempt_prefix(task))
    return [attempt for attempt, status in results.items()
            if re.fullmatch(rf'{prefix}-[0-9]{{3}}', attempt) and status not in DEFINITE
            and attempt not in reconciled]


def interrupted_attempts(interrupted, reconciled=()):
    """{task: attempt id} for crashed batches the owner has not reconciled (id may be '?')."""
    return {task: marker.get('first_attempt') or '?' for task, marker in (interrupted or {}).items()
            if marker.get('first_attempt') not in reconciled}


def eligible_tasks(activation, *, approved, approved_at, is_delivered, results=None, interrupted=None):
    since = _time(activation['approved_since'])
    results, reconciled = results or {}, activation.get('reconciled', [])
    blocked = interrupted_attempts(interrupted, reconciled)
    retired = set(activation.get('retired', []))
    picked = []
    for task in approved:
        if task in retired or task in blocked:
            continue  # A crashed batch's outcome is unknown: never replayed automatically.
        when = approved_at(task)
        if when is None or when < since or is_delivered(task) or unresolved(task, results, reconciled):
            continue
        picked.append(task)
    return picked[:20]


def unattended_record(activation, tasks, today_cap):
    record = {k: v for k, v in activation.items()
              if k not in ('approved_since', 'max_usd_per_month', 'reconciled', 'retired', 'auto_merge')}
    record.update(kind='factory_unattended_activation_v1', tasks=tasks, key_source='environment',
                  max_usd_per_day=str(today_cap))
    return record


class StateBranch:
    """The ledger lives on its own branch so spend survives ephemeral runners."""

    def __init__(self, state_dir, runner_root, run=subprocess.run, branch=STATE_BRANCH):
        self.state, self.root, self.run, self.branch = Path(state_dir), Path(runner_root), run, branch
        # Unique per worker: two workers writing identical state in the same second must still
        # produce different commits, or the loser's push is a silent no-op "success".
        self.worker = uuid.uuid4().hex

    def load(self):
        source = self.state / unattended.LEDGER
        if source.is_file():
            shutil.copyfile(source, self.root / unattended.LEDGER)
        path = self.root / unattended.LEDGER
        return json.loads(path.read_text()) if path.is_file() else {}

    def results(self):
        """Earlier attempt summaries (no secrets): restored so ids are never reused."""
        found, kept = {}, self.state / 'results'
        (self.root / 'dev-results').mkdir(parents=True, exist_ok=True)
        for path in sorted(kept.glob('*.json')) if kept.is_dir() else ():
            if not RESULT.fullmatch(path.name):
                continue
            shutil.copyfile(path, self.root / 'dev-results' / path.name)
            reserve(self.root, path.stem)
            try:
                found[path.stem] = json.loads(path.read_text()).get('outcome', {}).get('status')
            except (ValueError, AttributeError):
                found[path.stem] = None  # Unreadable counts as uncertain.
        return found

    def costs(self):
        """{attempt id: recorded spend, uncertain amounts included}; unreadable counts as unknown."""
        found, kept = {}, self.state / 'results'
        for path in sorted(kept.glob('*.json')) if kept.is_dir() else ():
            if not RESULT.fullmatch(path.name):
                continue
            try:
                data = json.loads(path.read_text())
                found[path.stem] = Decimal(str(data.get('total_cost_usd') or 0)) + \
                    Decimal(str(data.get('uncertain_max_usd') or 0))
            except (ValueError, AttributeError, ArithmeticError):
                found[path.stem] = None
        return found

    def interrupted(self):
        """{task: marker} for batches that started but never returned (a crashed worker)."""
        found = {}
        folder = self.state / INFLIGHT
        for path in sorted(folder.glob('*.json')) if folder.is_dir() else ():
            try:
                marker = json.loads(path.read_text())
                found[path.stem] = marker if RESULT.fullmatch(str(marker.get('first_attempt')) + '.json') else {}
            except (OSError, ValueError, AttributeError):
                found[path.stem] = {}  # Unreadable still blocks the task.
        return found

    def mark(self, task, active, now=None):
        """Write (or clear) the task's in-flight marker; the next persist makes it durable."""
        path = self.state / INFLIGHT / f'{task}.json'
        if not active:
            path.unlink(missing_ok=True)
            return
        spec = importlib.util.spec_from_file_location('run_owner_attempt', ROOT / 'scripts' / 'run_owner_attempt.py')
        owner = importlib.util.module_from_spec(spec); spec.loader.exec_module(owner)
        first = owner.next_attempt_id(self.root / 'dev-attempts', self.root / 'dev-inputs',
                                      projects.attempt_prefix(task))
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps({'task': task, 'first_attempt': first, 'worker': self.worker,
                                    'started_at': (now or datetime.now(timezone.utc)).isoformat(timespec='seconds')},
                                   indent=2) + '\n')

    def persist(self, message='Record cloud runner spend'):
        shutil.copyfile(self.root / unattended.LEDGER, self.state / unattended.LEDGER)
        results = self.root / 'dev-results'
        for path in sorted(results.glob('*.json')) if results.is_dir() else ():
            if RESULT.fullmatch(path.name):  # Attempt summaries only; they hold no secrets.
                (self.state / 'results').mkdir(exist_ok=True)
                shutil.copyfile(path, self.state / 'results' / path.name)
        git = ['git', '-C', str(self.state)]
        tracked = self.run([*git, 'ls-files', '--', INFLIGHT], capture_output=True, text=True, check=False).stdout
        paths = [*(['results'] if (self.state / 'results').is_dir() else []),
                 *([INFLIGHT] if (self.state / INFLIGHT).is_dir() or (tracked or '').strip() else [])]
        self.run([*git, 'add', '-A', '--', unattended.LEDGER, *paths], check=True)
        if self.run([*git, 'diff', '--cached', '--quiet'], check=False).returncode == 0:
            return
        self.run([*git, '-c', 'user.name=Factory cloud runner',
                  '-c', 'user.email=factory-cloud-runner@users.noreply.github.com',
                  'commit', '--quiet', '--no-verify', '-m', f'{message}\n\nWorker: {self.worker}'], check=True)
        self.run([*git, 'push', '--quiet', 'origin', f'HEAD:refs/heads/{self.branch}'], check=True, timeout=120)


def reserve(root, attempt):
    """Mark an attempt id as used so run_owner_attempt allocates the next one."""
    (Path(root) / 'dev-inputs' / attempt).mkdir(parents=True, exist_ok=True)


def run(runner_root, state_dir, mains, *, now=None, env=None, git=subprocess.run,
        approved=None, run_once=None, dry=False, control=None, state_branch=STATE_BRANCH):
    """One cloud run; with ``dry`` only reports which tasks would run (no keys, no spend)."""
    now = now or datetime.now(timezone.utc)
    root = Path(runner_root)
    root.mkdir(parents=True, exist_ok=True)
    activation = read_cloud_activation(ACTIVATION, now)
    if activation is None:
        return {'status': 'DISABLED', 'reason': 'no factory/runner/cloud-activation.json; nothing was run',
                'model_calls': 0}
    from owner_controls import read_control
    if read_control(control).get('paused'):  # The owner's `Pause factory` comment; fail-closed.
        return {'status': 'PAUSED', 'reason': 'paused by the owner; comment `Resume factory` to continue',
                'model_calls': 0}
    state = StateBranch(state_dir, root, git, branch=state_branch)
    ledger = state.load()
    month_left = Decimal(activation['max_usd_per_month']) - month_spent(ledger, now)
    today_cap = min(Decimal(activation['max_usd_per_day']), month_left)
    if today_cap <= 0:
        return {'status': 'MONTH_BUDGET_REACHED', 'model_calls': 0}
    # One clone of main per registered project (a bare path means bonus-library).
    mains = {SOURCE_REPOSITORY: mains} if isinstance(mains, (str, Path)) else dict(mains or {})
    heads = {repository: remote_heads(folder, git) for repository, folder in mains.items()}
    for head in (h for found in heads.values() for h in found):
        reserve(root, head.removeprefix('refs/heads/factory/'))

    def is_delivered(task):
        repository = projects.split_task(task)[0]['repository']
        if repository not in mains:
            return True  # No clone of its project this run: never build it blind.
        return delivered(task, heads[repository], mains[repository])
    results, interrupted = state.results(), state.interrupted()
    plans = []
    if approved is None:
        plans = materialize_plans(mains, results, state.costs(), factory_commits(state.state / 'results'))
        approved = unattended.approved_tasks()
    tasks = eligible_tasks(
        activation, approved=approved, results=results, interrupted=interrupted,
        approved_at=lambda t: approval_time(t, git), is_delivered=is_delivered)
    if not tasks:
        retired = set(activation.get('retired', []))
        waiting = sorted({*(a for t in approved if t not in retired
                            for a in unresolved(t, results, activation.get('reconciled', []))),
                          *(a for t, a in interrupted_attempts(interrupted, activation.get('reconciled', [])).items()
                            if t not in retired)})
        return {'status': 'NOTHING_TO_RUN', 'model_calls': 0,
                **({'needs_owner_review': waiting} if waiting else {}), **({'plans': plans} if plans else {})}
    if dry:
        return {'status': 'READY', 'tasks': tasks, 'model_calls': 0, **({'plans': plans} if plans else {})}
    (root / unattended.ACTIVATION).write_text(json.dumps(unattended_record(activation, tasks, today_cap)))
    return (run_once or unattended.run_once)(root, env=env, now=now, persist=state.persist,
                                             in_flight=lambda task, active: state.mark(task, active, now))


TASK_FOLDER = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')


def materialize_plans(mains, results, costs, commits=None):
    """Write the ready tasks of owner-approved plans into this checkout (never committed)."""
    import plan_approval
    import prepare_development_attempt as prepare
    # An unreadable cost is unknown: count the plan as spent so nothing more runs under it.
    unknown = Decimal(plan_approval.MAX_BUDGET)
    costs = {a: (unknown if c is None else c) for a, c in costs.items()}
    # A plan's attempt limit counts attempts on this Factory commit. Factory main changes
    # only by the owner's merge, so a held task gets fresh attempts only after the owner
    # merges a Factory fix, and always inside the plan's approved budget.
    if commits is not None:
        head = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', 'HEAD'], capture_output=True,
                              text=True, check=False).stdout.strip()
        results = {a: s for a, s in results.items() if commits.get(a) == head}
    report = plan_approval.materialize(mains, results=results, costs=costs,
                                       attempt_cap=lambda spec: prepare.attempt_cap(spec, 2))
    exclude_run_written(t for entry in report for t in entry['written'])
    return report


def factory_commits(folder):
    """{attempt id: the Factory commit it ran on}, from the kept attempt summaries."""
    found, folder = {}, Path(folder)
    for path in sorted(folder.glob('*.json')) if folder.is_dir() else ():
        try:
            found[path.stem] = json.loads(path.read_text()).get('factory_commit')
        except (OSError, ValueError, AttributeError):
            found[path.stem] = None
    return found


def exclude_run_written(tasks, root=ROOT):
    """Keep the checkout clean for the attempt's clean-tree checks: exactly these plan-written
    task folders are excluded (local to this run's .git; nothing else is hidden)."""
    lines = [f'/factory/projects/{t}/' for t in tasks if TASK_FOLDER.fullmatch(t)]
    if not lines:
        return
    path = Path(root) / '.git' / 'info' / 'exclude'
    path.parent.mkdir(parents=True, exist_ok=True)
    known = set(path.read_text().splitlines()) if path.is_file() else set()
    with path.open('a') as handle:
        for line in lines:
            if line not in known:
                handle.write(line + '\n')


def write_source_configs(runner_root, key_path, attempt_parent, env=None):
    """One private source fetch configuration per registered project (same app, own repository)."""
    written = []
    for record in projects.all_projects().values():
        written.append(write_source_config(runner_root, key_path, attempt_parent, env, project=record))
    return written


def write_source_config(runner_root, key_path, attempt_parent, env=None, project=None):
    from factory_runtime.private_source_composition import read_private_source_configuration
    env = os.environ if env is None else env
    fingerprint = subprocess.run(['openssl', 'rsa', '-in', str(key_path), '-pubout', '-outform', 'DER'],
                                 capture_output=True, check=True, timeout=10).stdout
    import base64
    config = {
        'schema': 1, 'app_client_id': env['FACTORY_SOURCE_APP_CLIENT_ID'].strip(),
        'installation_id': (project['installation_id'] if project else
                            int(env.get('FACTORY_SOURCE_INSTALLATION_ID') or DEFAULT_INSTALLATION_ID)),
        'repository': project['repository'] if project else SOURCE_REPOSITORY,
        'repository_id': project['repository_id'] if project else SOURCE_REPOSITORY_ID,
        'git_executable': shutil.which('git'), 'signer_executable': shutil.which('openssl'),
        'key_path': str(Path(key_path).resolve()),
        'public_fingerprint': 'SHA256:' + base64.b64encode(hashlib.sha256(fingerprint).digest()).decode(),
        'attempt_parent': str(Path(attempt_parent).resolve())}
    name = project['name'] if project else 'bonus-library'
    path = Path(runner_root) / projects.source_config_name(f'{name}-x')
    path.write_text(json.dumps(config, indent=2))
    read_private_source_configuration(path, 'sha256:' + hashlib.sha256(path.read_bytes()).hexdigest(),
                                      owner_authorized=True)
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('command', choices=('source-config', 'plan', 'run'))
    parser.add_argument('--runner-root', required=True)
    parser.add_argument('--key-path')
    parser.add_argument('--attempt-parent')
    parser.add_argument('--state-dir')
    parser.add_argument('--bonus-main', help='clone of bonus-library main (same as --main timbrydges/bonus-library=DIR)')
    parser.add_argument('--main', action='append', default=[],
                        help="clone of a registered project's main: owner/name=DIR; repeatable")
    parser.add_argument('--control', help='control.json from the factory-owner-controls branch, if any')
    args = parser.parse_args(argv)
    if args.command == 'source-config':
        for path in write_source_configs(args.runner_root, args.key_path, args.attempt_parent):
            print(f'{path.name} written')
        return 0
    mains = {}
    for value in ([f'{SOURCE_REPOSITORY}={args.bonus_main}'] if args.bonus_main else []) + args.main:
        repository, _, folder = value.partition('=')
        mains[projects.by_repository(repository)['repository']] = folder
    result = run(args.runner_root, args.state_dir, mains, dry=args.command == 'plan',
                 control=args.control)
    print(json.dumps(result, indent=2))
    if args.command == 'plan' and os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a') as handle:  # Expensive setup only when needed.
            handle.write(f"eligible={'true' if result['status'] == 'READY' else 'false'}\n")
    if args.command == 'plan':
        return 0  # Checking never fails the job; the run that stopped already notified the owner.
    return 0 if succeeded(result) else 1  # A failed job makes GitHub notify the owner.


def succeeded(result):
    if result['status'] == 'RAN':
        return all(str(r.get('status', '')).startswith(('APPROVED', 'ALREADY_DELIVERED', 'BUDGET_REACHED'))
                   for r in result['results'])
    if result['status'] == 'NOTHING_TO_RUN':
        return not result.get('needs_owner_review')  # Keep failing until the owner reviews.
    return result['status'] in ('DISABLED', 'PAUSED', 'MONTH_BUDGET_REACHED', 'READY')


if __name__ == '__main__':
    raise SystemExit(main())
