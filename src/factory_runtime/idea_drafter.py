"""Draft a Factory idea from the owner's plain-language request with one bounded model call.

The model sees the request and the repository's file list (paths and sizes only),
and returns the idea fields. This module converts and validates that output with
``task_intake.validate_idea``, pins it to the exact commit and manifest, and
records the file sizes. It never approves: the draft still goes through
``task_intake.draft`` as PENDING_APPROVAL and the owner's exact phrase.
"""
import json

from factory_state.model import StateError
from .task_intake import validate_idea

LISTED_PREFIXES = ('src/', 'tests/', 'supabase/migrations/')
MAX_LISTED_FILES = 600
MAX_REQUEST_CHARS = 2000


def drafting_turn(request, snapshot):
    if type(request) is not str or not request.strip() or len(request) > MAX_REQUEST_CHARS:
        raise StateError(f'a feature request of 1-{MAX_REQUEST_CHARS} characters is required')
    files = sorted((f.path, len(f.content)) for f in snapshot.files if f.path.startswith(LISTED_PREFIXES))
    from . import projects
    profile = projects.by_repository(snapshot.repository)['check_profile']
    return {'kind': 'factory_idea_drafting_v1', 'request': request, 'repository': snapshot.repository,
            # Modules the generated acceptance tests can import under this project's check profile.
            'behavior_modules': projects.BEHAVIOR_HINT[profile],
            'files': [{'path': p, 'bytes': n} for p, n in files[:MAX_LISTED_FILES]],
            'files_truncated': len(files) > MAX_LISTED_FILES}


def idea_from_draft(decision, *, snapshot, manifest_digest, model=None):
    """The validated, pinned idea; any malformed or unsafe draft fails closed."""
    try:
        raw = decision['idea']
        acceptance = []
        for criterion in raw['acceptance']:
            criterion = dict(criterion)
            if criterion.get('type') == 'returns':
                args = json.loads(criterion.pop('args_json'))
                criterion['args'], criterion['expect'] = args, json.loads(criterion.pop('expect_json'))
            acceptance.append(criterion)
        sizes = {f.path: len(f.content) for f in snapshot.files}
        idea = {'idea_id': raw['idea_id'], 'repository': snapshot.repository, 'target_commit': snapshot.commit,
                'source_manifest_digest': manifest_digest, 'objective': raw['objective'],
                'requirements': list(raw['requirements']), 'allowed_paths': list(raw['allowed_paths']),
                'builder_test': raw['builder_test'], 'acceptance': acceptance,
                'source_file_bytes': {p: sizes[p] for p in raw['allowed_paths'] if p in sizes}}
        if model is not None:
            idea['model'] = model
        if any(p.startswith('supabase/') for p in idea['allowed_paths']):
            raise ValueError('drafted ideas never change the schema; write migrations explicitly')
        return validate_idea(idea)
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise StateError(f'drafted idea rejected: {str(error)[:200]}') from None


async def draft_idea(request, *, snapshot, manifest_digest, invoker, target, max_cost_usd, model=None):
    """One bounded call; returns (idea, cost). The invoker enforces price, bytes and the cost cap."""
    if getattr(invoker, 'policy', None) is None or invoker.policy.workload != 'idea_drafting':
        raise StateError('an idea_drafting invoker is required')
    result = await invoker.invoke(target=target, turn=drafting_turn(request, snapshot),
                                  max_cost_usd=max_cost_usd, decision_schema_version='1')
    return idea_from_draft(result.decision, snapshot=snapshot, manifest_digest=manifest_digest,
                           model=model), result.cost_usd


# ---- Plans: one call drafts an ordered, multi-task feature ----------------------------

MIGRATION_CONTEXT_BYTES = 24000
PLAN_IDEA_FIELDS = ('idea_id', 'objective', 'requirements', 'allowed_paths', 'builder_test', 'acceptance')


def plan_drafting_turn(goal, snapshot):
    """The drafting turn plus the newest schema migrations (so a schema step matches the database)."""
    turn = dict(drafting_turn(goal, snapshot), kind='factory_plan_drafting_v1')
    migrations, used = [], 0
    for f in sorted((f for f in snapshot.files if f.path.startswith('supabase/migrations/')
                     and f.path.endswith('.sql')), key=lambda f: f.path, reverse=True):
        if used + len(f.content) > MIGRATION_CONTEXT_BYTES:
            break
        migrations.append({'path': f.path, 'sql': f.content.decode('utf-8', 'replace')})
        used += len(f.content)
    turn['migrations'] = sorted(migrations, key=lambda m: m['path'])
    return turn


def _criteria(raw):
    out = []
    for criterion in raw:
        criterion = dict(criterion)
        if criterion.get('type') == 'returns':
            args = json.loads(criterion.pop('args_json'))
            criterion['args'], criterion['expect'] = args, json.loads(criterion.pop('expect_json'))
        out.append(criterion)
    return out


def ideas_from_plan(decision, *, stamp, model=None):
    """Feature ideas (unpinned) from a drafted plan; a schema step gets its exact migration file.

    ``stamp`` is the 14-digit UTC timestamp used for a migration file name.
    """
    import re
    try:
        raw_ideas = decision['ideas']
        if type(raw_ideas) is not list or not 1 <= len(raw_ideas) <= 6:
            raise ValueError('a plan has 1-6 tasks')
        ideas = []
        for number, raw in enumerate(raw_ideas):
            idea = {k: raw[k] for k in PLAN_IDEA_FIELDS}
            idea['requirements'] = list(idea['requirements'])
            idea['allowed_paths'] = list(idea['allowed_paths'])
            idea['acceptance'] = _criteria(raw['acceptance'])
            if model is not None:
                idea['model'] = model
            if raw.get('depends_on'):
                idea['depends_on'] = list(raw['depends_on'])
            if any(p.startswith('supabase/') for p in idea['allowed_paths']):
                raise ValueError('only a schema step may touch supabase/, through its migration')
            name, sql = raw.get('migration_name', ''), raw.get('migration_sql', '')
            if name or sql:
                if number != 0 or not re.fullmatch(r'[a-z0-9_]{1,60}', name) or not sql.strip():
                    raise ValueError('a schema step is the first task, with a snake_case name and its SQL')
                lowered = sql.lower()
                if any(word in lowered for word in ('drop table', 'drop column', 'truncate', 'delete from',
                                                     'disable row level security', 'drop policy')):
                    raise ValueError('a drafted migration never drops, deletes or weakens row-level security')
                path = f'supabase/migrations/{stamp}_{name}.sql'
                idea['allowed_paths'] = [path, *idea['allowed_paths']][:8]
                idea['schema_migration'] = True
                idea['reference_files'] = {path: sql if sql.endswith('\n') else sql + '\n'}
            ideas.append(idea)
        if len({i['idea_id'] for i in ideas}) != len(ideas):
            raise ValueError('task ids in a plan must be unique')
        return ideas
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        raise StateError(f'drafted plan rejected: {str(error)[:200]}') from None


async def draft_plan(goal, *, snapshot, invoker, target, max_cost_usd, stamp, model=None):
    """One bounded call; returns (ideas, cost)."""
    if getattr(invoker, 'policy', None) is None or invoker.policy.workload != 'plan_drafting':
        raise StateError('a plan_drafting invoker is required')
    result = await invoker.invoke(target=target, turn=plan_drafting_turn(goal, snapshot),
                                  max_cost_usd=max_cost_usd, decision_schema_version='1')
    return ideas_from_plan(result.decision, stamp=stamp, model=model), result.cost_usd
