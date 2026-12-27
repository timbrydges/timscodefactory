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
