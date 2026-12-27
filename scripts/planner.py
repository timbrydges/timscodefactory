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
IDEA = re.compile(r'Idea(?: for ([a-z0-9-]{3,40}))?:\s*(\S.*)', re.DOTALL | re.IGNORECASE)
INTAKE = ROOT / 'factory' / 'intake'


def request_from_event(event):
    """(project record, request text) for an owner `Idea ...:` comment, or raise ValueError."""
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
        raise ValueError('start the comment with "Idea for <project>:" followed by the idea')
    name = (match.group(1) or 'bonus-library').lower()
    request = ' '.join(match.group(2).split())
    from factory_runtime.idea_drafter import MAX_REQUEST_CHARS
    if len(request) > MAX_REQUEST_CHARS:
        raise ValueError(f'keep the idea under {MAX_REQUEST_CHARS} characters')
    try:
        return projects.get(name), request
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


def plan(event, *, clone, state_dir, runner_root, control, now=None, draft=None, snapshot=None,
         git=subprocess.run, intake=INTAKE, ideas=None):
    now = now or datetime.now(timezone.utc)
    project, request = request_from_event(event)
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
    if (today + DRAFT_CAP > Decimal(activation['max_usd_per_day'])
            or month + DRAFT_CAP > Decimal(activation['max_usd_per_month'])):
        return {'status': 'BUDGET_REACHED', 'reason': 'drafting would pass the daily or monthly cap'}
    if snapshot is None:
        from factory_runtime.repository_snapshot import read_repository_snapshot
        commit = git(['git', '-C', str(clone), 'rev-parse', 'HEAD'], capture_output=True, text=True,
                     check=True).stdout.strip()
        snapshot = read_repository_snapshot(clone, repository=project['repository'], commit=commit)
    # Reserve the whole cap durably before the call; a failed push means nothing is called.
    unattended.record_spend(root, now, DRAFT_CAP)
    state.persist('Reserve planner drafting')
    try:
        idea, cost = (draft or model_draft)(request, snapshot, activation)
    except Exception as error:  # noqa: BLE001 - the outcome of a paid call is unknown: keep the reservation.
        return {'status': 'DRAFT_FAILED', 'reason': f'{type(error).__name__}: {str(error)[:300]}',
                'spent_usd_counted': str(DRAFT_CAP)}
    cost = max(Decimal(str(cost)), Decimal(0)) if Decimal(str(cost)).is_finite() else DRAFT_CAP
    unattended.record_spend(root, now, min(cost, DRAFT_CAP) - DRAFT_CAP)
    state.persist('Record planner drafting cost')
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


def pull_request_body(result, comment_url):
    lines = [f"The Planner drafted this task from [your idea]({comment_url}); nothing is approved, built "
             f"or spent beyond the drafting call (US${result['cost_usd']}).", '',
             f"**{result['task']}**: {result['objective']}", '', '**Requirements**', '',
             *(f'- {r}' for r in result['requirements']), '', '**Files it may change**', '',
             *(f'- `{p}`' for p in result['allowed_paths']), '',
             f"**Plan budget:** US${result['budget_usd']} in all, at most 2 attempts, inside the daily and "
             'monthly caps.', '',
             'To approve it, comment this phrase on this pull request, exactly as written:', '',
             '```', result['approval_phrase'], '```', '',
             'Then merge this pull request. The Factory builds, reviews, tests and merges it on its own '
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
