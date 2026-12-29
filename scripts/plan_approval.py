"""Project-level approval: one owner phrase approves a whole feature plan and its budget.

A plan is a feature file (``factory/intake/features/<id>.json``) with a
``budget_usd``. The owner comments, on its drafts pull request,

  Approve plan <feature_id> <12 hex>

which binds the exact feature file (every idea, the budget, the attempt limit).
The approval record lands in ``factory/intake/plan-approvals/<id>.json`` when the
owner merges that pull request. From then on the cloud runner, on each run:

1. re-reads the feature on main and checks it still matches the approved digest
   (any edit needs a new phrase);
2. drafts each task whose dependencies have merged, pinned to the project's
   current main, and treats it as owner-approved under the plan (in the runner's
   checkout only; nothing is committed to main);
3. stops a task after ``max_attempts_per_task`` recorded attempts, and stops the
   whole plan once its recorded spend (including uncertain amounts) plus the next
   attempt's cap would pass ``budget_usd``.

The daily and monthly caps, pause, auto-merge gates and the owner-only production
release are unchanged.
"""
from decimal import Decimal, InvalidOperation
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

from factory_runtime import projects, task_intake  # noqa: E402
from factory_state.scope import canonical  # noqa: E402
from factory_runtime.worker import digest  # noqa: E402

FEATURES = ROOT / 'factory' / 'intake' / 'features'
APPROVALS = ROOT / 'factory' / 'intake' / 'plan-approvals'
FEATURE_ID = re.compile(r'[a-z0-9][a-z0-9-]{2,62}')
PHRASE = re.compile(r'Approve plan ([a-z0-9][a-z0-9-]{2,62}) ([0-9a-f]{12})')
MAX_BUDGET = Decimal('30')
KIND = 'factory_plan_approval_v1'


def is_plan(feature):
    return type(feature) is dict and 'budget_usd' in feature


def validate_plan(feature):
    if not is_plan(feature) or not FEATURE_ID.fullmatch(str(feature.get('feature_id', ''))):
        raise ValueError('a plan is a feature with a feature_id and budget_usd')
    projects.by_repository(feature.get('repository'))
    try:
        budget = Decimal(str(feature['budget_usd']))
    except InvalidOperation:
        raise ValueError('budget_usd must be a decimal amount') from None
    if type(feature['budget_usd']) is not str or not budget.is_finite() or not Decimal(0) < budget <= MAX_BUDGET:
        raise ValueError(f'budget_usd must be a string amount above 0 and at most {MAX_BUDGET}')
    attempts = feature.get('max_attempts_per_task', 2)
    if type(attempts) is not int or not 1 <= attempts <= 3:
        raise ValueError('max_attempts_per_task must be 1, 2 or 3')
    if type(feature.get('ideas')) is not list or not 1 <= len(feature['ideas']) <= 12:
        raise ValueError('a plan holds 1-12 ideas')
    return feature


def plan_digest(feature):
    return digest(canonical(validate_plan(feature)))


def approval_phrase(feature):
    return f"Approve plan {feature['feature_id']} {plan_digest(feature)[7:19]}"


def approve(feature_id, phrase, *, features=FEATURES, approvals=APPROVALS):
    """Write the plan approval record for the owner's exact phrase; never overwrites one."""
    if not FEATURE_ID.fullmatch(feature_id):
        raise ValueError('feature id required')
    feature = json.loads((Path(features) / f'{feature_id}.json').read_bytes())
    if feature.get('feature_id') != feature_id or phrase != approval_phrase(feature):
        raise ValueError("the owner's exact approval phrase for this plan is required")
    record = {'kind': KIND, 'feature_id': feature_id, 'repository': feature['repository'],
              'feature_digest': plan_digest(feature), 'budget_usd': feature['budget_usd'],
              'max_attempts_per_task': feature.get('max_attempts_per_task', 2),
              'approved_by': task_intake.OWNER}
    Path(approvals).mkdir(parents=True, exist_ok=True)
    with (Path(approvals) / f'{feature_id}.json').open('x') as handle:
        handle.write(json.dumps(record, indent=2, sort_keys=True) + '\n')
    return record


def approved_plans(features=FEATURES, approvals=APPROVALS):
    """[(feature, approval)] whose feature file still matches the approved digest."""
    found = []
    for path in sorted(Path(approvals).glob('*.json')) if Path(approvals).is_dir() else ():
        try:
            approval = json.loads(path.read_bytes())
            feature = json.loads((Path(features) / path.name).read_bytes())
            if (approval.get('kind') != KIND or approval.get('approved_by') != task_intake.OWNER
                    or approval.get('feature_id') != path.stem or feature.get('feature_id') != path.stem
                    or approval.get('feature_digest') != plan_digest(feature)):
                continue  # An edited plan, or a malformed record, approves nothing.
        except (OSError, ValueError, KeyError, TypeError):
            continue
        found.append((feature, approval))
    return found


def _attempts(task, results):
    prefix = re.escape(projects.attempt_prefix(task))
    return [a for a in results if re.fullmatch(rf'{prefix}-[0-9]{{3}}', a)]


def plan_spent(tasks, costs):
    """Recorded spend of every attempt of the plan's tasks, uncertain amounts included."""
    return sum((costs.get(a, Decimal(0)) for t in tasks for a in _attempts(t, costs)), Decimal(0))


def materialize(mains, *, results, costs, attempt_cap, features=FEATURES, approvals=APPROVALS,
                projects_dir=None):
    """Write the ready tasks of approved plans as plan-approved tasks; return a report.

    ``mains`` maps repository to a clone of its main; ``results`` and ``costs`` map
    attempt ids to their recorded status and spend (total plus uncertain).
    """
    import feature_pipeline
    folder = Path(projects_dir) if projects_dir else ROOT / 'factory' / 'projects'
    report = []
    for feature, approval in approved_plans(features, approvals):
        repository = feature['repository']
        entry = {'plan': feature['feature_id'], 'written': [], 'held': []}
        report.append(entry)
        if repository not in mains:
            entry['held'].append({'reason': 'no clone of the project this run'})
            continue
        with tempfile.TemporaryDirectory() as scratch:
            # Draft into scratch: nothing here is an owner-visible pending record.
            (Path(scratch) / 'features').mkdir()
            (Path(scratch) / 'features' / f"{feature['feature_id']}.json").write_text(json.dumps(feature))
            try:
                advanced = feature_pipeline.advance(feature['feature_id'], mains[repository],
                                                    features=Path(scratch) / 'features', intake=scratch,
                                                    fetch=False)
            except ValueError as error:  # PlanError included.
                # One plan that can't be drafted holds only itself, never the other plans.
                entry['held'].append({'reason': f'plan cannot be drafted: {str(error)[:200]}'})
                continue
            tasks = [feature_pipeline.task_id(t, repository) for t in advanced['order']]
            spent = plan_spent(tasks, costs)
            entry['spent_usd'] = str(spent)
            entry['repository'] = repository
            entry['complete'] = set(advanced['order']) <= set(advanced['merged'])
            entry['migrations'] = sorted(p for i in feature['ideas'] for p in i.get('reference_files', {})
                                         if p.startswith('supabase/migrations/'))
            for drafted in advanced['drafted']:
                task = drafted['task']
                record = json.loads((Path(scratch) / f'{task}.json').read_bytes())
                if (folder / task).exists():
                    if not _plan_written(folder / task):
                        entry['held'].append({'task': task, 'reason': 'already approved individually'})
                        continue
                    shutil.rmtree(folder / task)  # Written by an earlier step of this run: redraft at this main.
                if len(_attempts(task, results)) >= approval['max_attempts_per_task']:
                    entry['held'].append({'task': task, 'reason': 'attempt limit reached; needs the owner'})
                    continue
                cap = attempt_cap(record['task'])
                if spent + cap > Decimal(approval['budget_usd']):
                    entry['held'].append({'task': task, 'reason': 'plan budget reached'})
                    continue
                left = approval['max_attempts_per_task'] - len(_attempts(task, results))
                approved = {**record, 'status': task_intake.APPROVED, 'approved_by': task_intake.OWNER,
                            'plan_approval': {'feature_id': feature['feature_id'],
                                              'feature_digest': approval['feature_digest'],
                                              'attempts_left': left}}
                task_intake.write_approved(approved, folder)
                entry['written'].append(task)
                spent += cap  # Tasks written together could all run in this run: count each cap.
    return report


def _plan_written(path):
    """An uncommitted task folder this module wrote (it carries a plan approval)."""
    try:
        return bool(json.loads((path / 'intake.json').read_bytes()).get('plan_approval'))
    except (OSError, ValueError, AttributeError):
        return False


def approval_time(record, run=subprocess.run):
    """When the plan approval reached main (the commit time of its record), or None."""
    plan = (record or {}).get('plan_approval') or {}
    if not FEATURE_ID.fullmatch(str(plan.get('feature_id', ''))):
        return None
    out = run(['git', '-C', str(ROOT), 'log', '-1', '--format=%cI', '--',
               f"factory/intake/plan-approvals/{plan['feature_id']}.json"],
              capture_output=True, text=True, check=True).stdout.strip()
    return out or None
