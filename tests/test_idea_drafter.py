"""Idea drafter: plain-language request -> validated, pinned idea through the real adapter. No network."""
import asyncio
import copy
import json
from decimal import Decimal
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from factory_runtime import idea_drafter, task_intake  # noqa: E402
from factory_runtime.openai_provider import (OpenAIProviderPolicy, OpenAIResponsesProviderInvoker,  # noqa: E402
                                             ProviderHTTPResponse, _decision_schema)
from factory_state.model import StateError  # noqa: E402
import test_openai_provider as provider_fixtures  # noqa: E402

SNAPSHOT = SimpleNamespace(repository='timbrydges/bonus-library', commit='c' * 40, files=(
    SimpleNamespace(path='src/app/dashboard/draft-review.tsx', content=b'x' * 9500),
    SimpleNamespace(path='src/lib/reading-time.ts', content=b'y' * 300),
    SimpleNamespace(path='package.json', content=b'{}')))
DRAFT = {'idea': {
    'idea_id': 'copy-description',
    'objective': 'Let the owner copy a draft description with one click.',
    'requirements': ['Create src/lib/copy-text.ts exporting copyLabel(copied: boolean): string.'],
    'allowed_paths': ['src/lib/copy-text.ts', 'src/app/dashboard/draft-review.tsx', 'tests/copy-text.test.mjs'],
    'builder_test': 'tests/copy-text.test.mjs',
    'acceptance': [
        {'type': 'exports', 'module': 'src/lib/copy-text.ts', 'names': ['copyLabel']},
        {'type': 'returns', 'module': 'src/lib/copy-text.ts', 'function': 'copyLabel',
         'args_json': '[true]', 'expect_json': '"Copied"'},
        {'type': 'source_contains', 'path': 'src/app/dashboard/draft-review.tsx', 'text': 'copyLabel('}]}}


class Transport:
    def __init__(self, draft):
        self.draft, self.requests = draft, []

    async def post_json(self, *, endpoint, headers, body, timeout_seconds):
        self.requests.append(json.loads(body))
        return ProviderHTTPResponse(200, json.dumps(provider_fixtures.provider_payload(self.draft)).encode())


def run(draft):
    transport = Transport(draft)
    invoker = OpenAIResponsesProviderInvoker(provider_fixtures.CountingCredentialSource(),
        provider_fixtures.StaticPricingSource(), transport,
        policy=OpenAIProviderPolicy(live_enabled=True, workload='idea_drafting', max_output_tokens=4096,
                                    reasoning_effort='low'))
    idea, cost = asyncio.run(idea_drafter.draft_idea('Add a copy button next to the description.',
        snapshot=SNAPSHOT, manifest_digest='sha256:' + 'd' * 64, invoker=invoker,
        target=provider_fixtures.TARGET, max_cost_usd=Decimal('0.25'), model='gpt-6.1-terra'))
    return idea, cost, transport


class IdeaDrafterTests(unittest.TestCase):
    def test_request_becomes_a_pinned_valid_idea_that_drafts_pending(self):
        idea, cost, transport = run(DRAFT)
        self.assertEqual((idea['target_commit'], idea['source_manifest_digest']), ('c' * 40, 'sha256:' + 'd' * 64))
        self.assertEqual(idea['source_file_bytes'], {'src/app/dashboard/draft-review.tsx': 9500})
        self.assertEqual(idea['acceptance'][1]['args'], [True])
        self.assertEqual(idea['acceptance'][1]['expect'], 'Copied')
        self.assertEqual(idea['model'], 'gpt-6.1-terra')
        self.assertGreater(cost, 0)
        record = task_intake.draft(idea)
        self.assertEqual(record['status'], 'PENDING_APPROVAL')
        [request] = transport.requests
        turn = json.loads(request['input'])
        self.assertEqual(turn['kind'], 'factory_idea_drafting_v1')
        # The model sees paths and sizes only, never file contents.
        self.assertEqual(turn['files'], [{'path': 'src/app/dashboard/draft-review.tsx', 'bytes': 9500},
                                         {'path': 'src/lib/reading-time.ts', 'bytes': 300}])
        self.assertEqual(request['text']['format']['schema'], _decision_schema('idea_drafting'))

    def test_unsafe_or_malformed_drafts_fail_closed(self):
        def changed(**fields):
            draft = copy.deepcopy(DRAFT); draft['idea'].update(fields); return draft
        bad_json = copy.deepcopy(DRAFT); bad_json['idea']['acceptance'][1]['args_json'] = 'not json'
        for draft in (changed(allowed_paths=['tests/factory-acceptance/x.acceptance.test.mjs', 'tests/copy-text.test.mjs']),
                      changed(allowed_paths=['supabase/migrations/20261201000000_x.sql', 'tests/copy-text.test.mjs']),
                      changed(idea_id='Bad Id'), changed(builder_test='tests/other.test.mjs'), bad_json):
            with self.subTest(draft=draft['idea']['idea_id']), self.assertRaises(StateError):
                run(draft)

    def test_requests_are_bounded_and_the_workload_is_required(self):
        with self.assertRaises(StateError):
            idea_drafter.drafting_turn('', SNAPSHOT)
        with self.assertRaises(StateError):
            idea_drafter.drafting_turn('x' * 2001, SNAPSHOT)
        review = SimpleNamespace(policy=SimpleNamespace(workload='task_review'))
        with self.assertRaises(StateError):
            asyncio.run(idea_drafter.draft_idea('x', snapshot=SNAPSHOT, manifest_digest='d', invoker=review,
                                                target=None, max_cost_usd=Decimal('1')))

    def test_worst_case_draft_fits_its_cap(self):
        # 42020 request bytes at US$4/M plus 4096 output tokens at US$20/M.
        self.assertLessEqual((Decimal(42020) * 4 + Decimal(4096) * 20) / 1_000_000, Decimal('0.25'))


if __name__ == '__main__':
    unittest.main()
