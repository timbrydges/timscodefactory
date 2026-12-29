"""Planner: the owner's plain-language idea becomes a drafted task, by comment.

  python scripts/planner.py parse --event EVENT.json
  python scripts/planner.py draft --event EVENT.json --clone DIR --state-dir DIR --runner-root DIR --control FILE

The owner comments on any issue or pull request in this repository:

  Idea for <project>: <what you want, in plain words>
  Idea: <...>                 (Bonus Library)

One bounded model call (cap US$0.25, counted in the cloud runner's daily and
monthly caps before the call is made) turns it into a task for the named
registered project, pinned to that project's current main. The result is a one-task
plan (feature file with a budget): the workflow opens a drafts pull request with
its exact ``Approve plan`` phrase, and nothing is built or spent further until
the owner approves it and merges that pull request.
Paused, inactive or over-budget Factory: nothing is called.
"""
import argparse
import asyncio
from datetime import datetime, timezone
from decimal import Decimal
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))

import cloud_runner  # noqa: E402
import owner_controls  # noqa: E402
import unattended_runner as unattended  # noqa: E402
from factory_runtime import projects, task_intake  # noqa: E402

DRAFT_CAP = Decimal('0.25')
PLAN_BUDGET = '6.00'  # Two worst-case attempts (US$3.00 cap each); actual runs cost cents.
PLAN_FIELDS = ('idea_id', 'objective', 'requirements', 'allowed_paths', 'builder_test', 'model', 'acceptance')
IDEA = re.compile(r'(Idea|Plan)(?: for ([a-z0-9-]{3,40}))?:\s*(\S.*)', re.DOTALL | re.IGNORECASE)
PLAN_DRAFT_CAP = Decimal('0.75')  # One larger call drafts a whole plan (draft_idea.PLAN_* bounds).
PER_TASK_BUDGET, MAX_PLAN_BUDGET = Decimal('6.00'), Decimal('30.00')
INTAKE = ROOT / 'factory' / 'intake'


def request_from_event(event):
    """(project record, request text) for an owner `Idea ...:` or `Plan ...:` comment."""
    return command_from_event(event)[1:]


def command_from_event(event):
    """('idea' or 'plan', project record, request text) for an owner comment, or raise ValueError."""
    if event.get('action') != 'created':
        raise ValueError('only newly created comments count')
    comment = event.get('comment') or {}
    user = comment.get('user') or {}
    if type(user.get('id')) is not int or user['id'] != owner_controls.OWNER_GITHUB_ID or user.get('type') != 'User':
        raise ValueError("only the owner's own account may plan work")
    if (event.get('repository') or {}).get('full_name') != owner_controls.REPOSITORY:
        raise ValueError('ideas are taken only in this repository')
    body = comment.get('body')
    match = IDEA.fullmatch(body.strip()) if type(body) is str else None
    if not match:
        raise ValueError('start the comment with "Idea for <project>:" or "Plan for <project>:"')
    mode = match.group(1).lower()
    name = (match.group(2) or 'bonus-library').lower()
    request = ' '.join(match.group(3).split())
    from factory_runtime.idea_drafter import MAX_REQUEST_CHARS
    if len(request) > MAX_REQUEST_CHARS:
        raise ValueError(f'keep the idea under {MAX_REQUEST_CHARS} characters')
    try:
        return mode, projects.get(name), request
    except ValueError:
        raise ValueError(f'unknown project {name}; registered: '
                         + ', '.join(sorted(projects.all_projects()))) from None


def unique_idea_id(idea_id, project, intake=INTAKE):
    """The drafted id, suffixed -2, -3 ... when that task was drafted before."""
    base = idea_id.removeprefix(project['name'] + '-')[:min(56, 58 - len(project['name']))].rstrip('-')
    candidate, number = base, 1
    name = project['name']
    while any(path.exists() for path in (Path(intake) / f'{name}-{candidate}.json',
                                         Path(intake) / 'features' / f'{name}-{candidate}.json',
                                         ROOT / 'factory' / 'projects' / f'{name}-{candidate}')):
        number += 1
        candidate = f'{base}-{number}'
    return candidate


def model_draft(request, snapshot, activation):
    """The real drafting call: one bounded OpenAI request at the owner's activation prices."""
    import draft_idea
    from factory_runtime import idea_drafter
    from factory_runtime.private_source import snapshot_manifest_digest
    from factory_runtime.provider_broker_service import ResolvedProviderTarget
    model = 'gpt-6.1-terra'
    return asyncio.run(idea_drafter.draft_idea(
        request, snapshot=snapshot, manifest_digest=snapshot_manifest_digest(snapshot),
        invoker=draft_idea.invoker(model, activation['input_price'], activation['output_price']),
        target=ResolvedProviderTarget('openai', model, 'development-pinned-v1'),
        max_cost_usd=DRAFT_CAP, model=model))


def model_plan_draft(goal, snapshot, activation, stamp):
    """The real plan call: one bounded OpenAI request drafting 1-6 ordered tasks."""
    import draft_idea
    from factory_runtime import idea_drafter
    from factory_runtime.provider_broker_service import ResolvedProviderTarget
    model = 'gpt-6.1-terra'
    return asyncio.run(idea_drafter.draft_plan(
        goal, snapshot=snapshot, stamp=stamp,
        invoker=draft_idea.invoker(model, activation['input_price'], activation['output_price'], 'plan_drafting'),
        target=ResolvedProviderTarget('openai', model, 'development-pinned-v1'),
        max_cost_usd=PLAN_DRAFT_CAP, model=model))


def plan(event, *, clone, state_dir, runner_root, control, now=None, draft=None, snapshot=None,
         git=subprocess.run, intake=INTAKE, ideas=None, plan_draft=None):
    now = now or datetime.now(timezone.utc)
    mode, project, request = command_from_event(event)
    cap = PLAN_DRAFT_CAP if mode == 'plan' else DRAFT_CAP
    activation = cloud_runner.read_cloud_activation(cloud_runner.ACTIVATION, now)
    if activation is None:
        return {'status': 'DISABLED', 'reason': 'the cloud activation record is missing or expired'}
    if owner_controls.read_control(control).get('paused'):
        return {'status': 'PAUSED', 'reason': 'the Factory is paused; comment `Resume factory` first'}
    root = Path(runner_root); root.mkdir(parents=True, exist_ok=True)
    state = cloud_runner.StateBranch(state_dir, root, git)
    ledger = state.load()
    today, _ = unattended.spent_today(root, now)
    month = cloud_runner.month_spent(ledger, now)
    if (today + cap > Decimal(activation['max_usd_per_day'])
            or month + cap > Decimal(activation['max_usd_per_month'])):
        return {'status': 'BUDGET_REACHED', 'reason': 'drafting would pass the daily or monthly cap'}
    if snapshot is None:
        from factory_runtime.repository_snapshot import read_repository_snapshot
        commit = git(['git', '-C', str(clone), 'rev-parse', 'HEAD'], capture_output=True, text=True,
                     check=True).stdout.strip()
        snapshot = read_repository_snapshot(clone, repository=project['repository'], commit=commit)
    # Reserve the whole cap durably before the call; a failed push means nothing is called.
    unattended.record_spend(root, now, cap)
    state.persist('Reserve planner drafting')
    try:
        if mode == 'plan':
            drafted, cost = (plan_draft or model_plan_draft)(request, snapshot, activation,
                                                             now.strftime('%Y%m%d%H%M%S'))
        else:
            drafted, cost = (draft or model_draft)(request, snapshot, activation)
    except Exception as error:  # noqa: BLE001 - the outcome of a paid call is unknown: keep the reservation.
        return {'status': 'DRAFT_FAILED', 'reason': f'{type(error).__name__}: {str(error)[:300]}',
                'spent_usd_counted': str(cap)}
    cost = max(Decimal(str(cost)), Decimal(0)) if Decimal(str(cost)).is_finite() else cap
    unattended.record_spend(root, now, min(cost, cap) - cap)
    state.persist('Record planner drafting cost')
    if mode == 'plan':
        return write_plan(drafted, project=project, goal=request, cost=cost, snapshot=snapshot,
                          intake=intake, ideas=ideas)
    idea = drafted
    idea = dict(idea, idea_id=unique_idea_id(idea['idea_id'], project, intake))
    task_intake.draft(idea)  # The same intake rules a per-task draft must pass.
    task = projects.task_id_for(project['repository'], idea['idea_id'])
    # A one-task plan: one owner phrase approves it, its budget and its retries.
    feature = {'feature_id': task, 'repository': project['repository'], 'budget_usd': PLAN_BUDGET,
               'max_attempts_per_task': 2, 'ideas': [{k: idea[k] for k in PLAN_FIELDS if k in idea}]}
    import plan_approval
    from factory_runtime import task_plan
    plan_approval.validate_plan(feature)
    task_plan.plan({k: feature[k] for k in ('feature_id', 'repository', 'ideas')})
    folder = Path(ideas or Path(intake) / 'ideas'); folder.mkdir(parents=True, exist_ok=True)
    with (folder / f'{task}.json').open('x') as handle:
        handle.write(json.dumps(dict(idea, owner_request=request), indent=2, ensure_ascii=False) + '\n')
    (Path(intake) / 'features').mkdir(parents=True, exist_ok=True)
    with (Path(intake) / 'features' / f'{task}.json').open('x') as handle:
        handle.write(json.dumps(feature, indent=2, ensure_ascii=False) + '\n')
    return {'status': 'DRAFTED', 'project': project['name'], 'task': task, 'cost_usd': str(cost),
            'objective': idea['objective'], 'requirements': idea['requirements'],
            'allowed_paths': idea['allowed_paths'], 'budget_usd': PLAN_BUDGET,
            'approval_phrase': plan_approval.approval_phrase(feature)}


def write_plan(drafted, *, project, goal, cost, snapshot, intake=INTAKE, ideas=None):
    """Write a multi-task plan (feature file with budget); validated before anything is written."""
    import plan_approval
    from factory_runtime import task_plan
    renamed, taken = {}, set()
    for idea in drafted:
        new = unique_idea_id(idea['idea_id'], project, intake)
        while new in taken:  # Unique within the plan too.
            new = unique_idea_id(new + '-b', project, intake)
        renamed[idea['idea_id']] = new
        taken.add(new)
    plan_ideas = []
    for idea in drafted:
        idea = dict(idea, idea_id=renamed[idea['idea_id']])
        if 'depends_on' in idea:
            unknown = [d for d in idea['depends_on'] if d not in renamed]
            if unknown:
                raise ValueError(f'task {idea["idea_id"]} depends on unknown task {unknown[0]}')
            idea['depends_on'] = [renamed[d] for d in idea['depends_on']]
        plan_ideas.append(idea)
    budget = min(PER_TASK_BUDGET * len(plan_ideas), MAX_PLAN_BUDGET)
    feature_id = unique_idea_id(plan_ideas[-1]['idea_id'] + '-plan', project, intake)
    feature_id = projects.task_id_for(project['repository'], feature_id)
    feature = {'feature_id': feature_id, 'repository': project['repository'], 'budget_usd': f'{budget:.2f}',
               'max_attempts_per_task': 2, 'ideas': plan_ideas}
    plan_approval.validate_plan(feature)
    order = task_plan.plan({k: feature[k] for k in ('feature_id', 'repository', 'ideas')})['order']
    folder = Path(ideas or Path(intake) / 'ideas'); folder.mkdir(parents=True, exist_ok=True)
    with (folder / f'{feature_id}.json').open('x') as handle:
        handle.write(json.dumps({'owner_request': goal, 'repository': project['repository'],
                                 'target_commit': snapshot.commit, 'ideas': plan_ideas},
                                indent=2, ensure_ascii=False) + '\n')
    (Path(intake) / 'features').mkdir(parents=True, exist_ok=True)
    with (Path(intake) / 'features' / f'{feature_id}.json').open('x') as handle:
        handle.write(json.dumps(feature, indent=2, ensure_ascii=False) + '\n')
    by_id = {i['idea_id']: i for i in plan_ideas}
    tasks = [{'task': projects.task_id_for(project['repository'], t), 'objective': by_id[t]['objective'],
              'requirements': by_id[t]['requirements'], 'allowed_paths': by_id[t]['allowed_paths'],
              'depends_on': by_id[t].get('depends_on', []),
              **({'migration': next(iter(by_id[t]['reference_files'].items()))}
                 if by_id[t].get('schema_migration') else {})}
             for t in order if t in by_id]
    return {'status': 'DRAFTED', 'project': project['name'], 'task': feature_id, 'cost_usd': str(cost),
            'objective': goal, 'tasks': tasks, 'budget_usd': feature['budget_usd'],
            'approval_phrase': plan_approval.approval_phrase(feature)}


def pull_request_body(result, comment_url):
    if 'tasks' in result:
        return plan_request_body(result, comment_url)
    return idea_request_body(result, comment_url)


def plan_request_body(result, comment_url):
    lines = [f"The Planner drafted this {len(result['tasks'])}-task plan from [your goal]({comment_url}); "
             f"nothing is approved, built or spent beyond the drafting call (US${result['cost_usd']}).", '',
             f"**Goal:** {result['objective']}", '']
    for number, task in enumerate(result['tasks'], 1):
        after = f" (after {', '.join(task['depends_on'])})" if task['depends_on'] else ''
        lines += [f"### {number}. `{task['task']}`{after}", '', task['objective'], '',
                  *(f'- {r}' for r in task['requirements']), '',
                  'Files: ' + ', '.join(f'`{p}`' for p in task['allowed_paths']), '']
        if 'migration' in task:
            path, sql = task['migration']
            lines += [f'**Database change** (`{path}`). The Factory never touches your database: once this '
                      'task merges, run this SQL in Supabase (SQL Editor) before you release.', '',
                      '```sql', sql.rstrip('\n'), '```', '']
    lines += [f"**Plan budget:** US${result['budget_usd']} in all, at most 2 attempts per task, inside the daily "
              'and monthly caps. Tasks run in the order shown as each one merges.', '',
              'To approve the whole plan, comment this phrase on this pull request, exactly as written:', '',
              '```', result['approval_phrase'], '```', '',
              'The Factory then merges this pull request and builds, reviews, tests and merges each task on its '
              'own when every gate passes. To drop it, close this pull request.']
    return '\n'.join(lines)


def idea_request_body(result, comment_url):
    lines = [f"The Planner drafted this task from [your idea]({comment_url}); nothing is approved, built "
             f"or spent beyond the drafting call (US${result['cost_usd']}).", '',
             f"**{result['task']}**: {result['objective']}", '', '**Requirements**', '',
             *(f'- {r}' for r in result['requirements']), '', '**Files it may change**', '',
             *(f'- `{p}`' for p in result['allowed_paths']), '',
             f"**Plan budget:** US${result['budget_usd']} in all, at most 2 attempts, inside the daily and "
             'monthly caps.', '',
             'To approve it, comment this phrase on this pull request, exactly as written:', '',
             '```', result['approval_phrase'], '```', '',
             'The Factory then merges this pull request and builds, reviews, tests and merges it on its own '
             'when every gate passes. To drop it, close this pull request.']
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('parse'); p.add_argument('--event', required=True)
    d = sub.add_parser('draft')
    for flag in ('--event', '--clone', '--state-dir', '--runner-root', '--control', '--result'):
        d.add_argument(flag, required=flag != '--control')
    b = sub.add_parser('body'); b.add_argument('--result', required=True); b.add_argument('--comment-url', required=True)
    args = parser.parse_args(argv)
    if args.command == 'parse':
        project, _ = request_from_event(json.loads(Path(args.event).read_text()))
        print(project['repository'])
        return 0
    if args.command == 'body':
        print(pull_request_body(json.loads(Path(args.result).read_text()), args.comment_url))
        return 0
    result = plan(json.loads(Path(args.event).read_text()), clone=args.clone, state_dir=args.state_dir,
                  runner_root=args.runner_root, control=args.control)
    Path(args.result).write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items() if k != 'requirements'}, indent=2))
    return 0 if result['status'] == 'DRAFTED' else 1


if __name__ == '__main__':
    raise SystemExit(main())
