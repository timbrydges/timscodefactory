"""Planner: owner idea comment -> one capped drafting call -> PENDING_APPROVAL task. No network."""
from datetime import datetime, timezone
from decimal import Decimal
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('planner', ROOT / 'scripts' / 'planner.py')
planner = importlib.util.module_from_spec(spec); spec.loader.exec_module(planner)
from factory_runtime.repository_snapshot import RepositorySnapshot, RepositoryFile  # noqa: E402

NOW = datetime(2026, 12, 27, 12, tzinfo=timezone.utc)


def event(body, user_id=214414801, repo='timbrydges/timscodefactory', action='created'):
    return {'action': action, 'repository': {'full_name': repo},
            'comment': {'body': body, 'user': {'id': user_id, 'type': 'User'}}}


def idea(**changes):
    value = {'idea_id': 'word-lengths', 'repository': 'timbrydges/factory-test-app',
             'target_commit': 'a' * 40, 'source_manifest_digest': 'sha256:' + 'b' * 64,
             'objective': 'Add wordLengths(text)', 'requirements': ['Export wordLengths from src/text.mjs'],
             'allowed_paths': ['src/text.mjs', 'tests/word-lengths.test.mjs'],
             'builder_test': 'tests/word-lengths.test.mjs', 'model': 'gpt-6.1-terra',
             'acceptance': [{'type': 'exports', 'module': 'src/text.mjs', 'names': ['wordLengths']}]}
    value.update(changes)
    return value


class Git:
    def __init__(self, push_fails=False):
        self.calls, self.push_fails = [], push_fails

    def __call__(self, args, **kw):
        import subprocess
        self.calls.append(args)
        if self.push_fails and 'push' in args:
            raise subprocess.CalledProcessError(1, args)
        changed = 'diff' in args  # The staged ledger always differs, so persist commits and pushes.
        return subprocess.CompletedProcess(args, 1 if changed else 0, stdout='', stderr='')


class ParseTests(unittest.TestCase):
    def test_owner_idea_names_its_project(self):
        project, request = planner.request_from_event(event('Idea for factory-test-app:  count  word lengths '))
        self.assertEqual((project['name'], request), ('factory-test-app', 'count word lengths'))
        project, _ = planner.request_from_event(event('Idea: a dark mode toggle'))
        self.assertEqual(project['name'], 'bonus-library')

    def test_only_the_owners_new_comment_in_this_repository(self):
        for bad in (event('Idea: x', user_id=1), event('Idea: x', repo='someone/else'),
                    event('Idea: x', action='edited'), event('Please add x'), event('Idea for nobody-app: x'),
                    event('Idea: ' + 'x' * 3000)):
            with self.subTest(bad), self.assertRaises(ValueError):
                planner.request_from_event(bad)


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.state, self.root, self.intake = base / 'state', base / 'root', base / 'intake'
        self.state.mkdir(); self.intake.mkdir()
        self.calls = []
        self.snapshot = RepositorySnapshot('timbrydges/factory-test-app', 'a' * 40,
                                           (RepositoryFile('src/text.mjs', b'export {};\n', False),))

    def draft(self, request, snapshot, activation):
        # The reservation must already be durable when the paid call is made.
        self.calls.append(json.loads((self.state / 'unattended-ledger.json').read_text()))
        return idea(), Decimal('0.004')

    def go(self, body='Idea for factory-test-app: word lengths', control=None, git=None, draft=None):
        return planner.plan(event(body), clone='unused', state_dir=self.state, runner_root=self.root,
                            control=control, now=NOW, draft=draft or self.draft, snapshot=self.snapshot,
                            git=git or Git(), intake=self.intake)

    def test_drafts_a_one_task_plan_after_reserving_the_cap(self):
        result = self.go()
        self.assertEqual(result['status'], 'DRAFTED')
        self.assertEqual(result['task'], 'factory-test-app-word-lengths')
        self.assertTrue(result['approval_phrase'].startswith('Approve plan factory-test-app-word-lengths '))
        self.assertEqual(self.calls, [{'2026-12-27': '0.25'}])
        ledger = json.loads((self.state / 'unattended-ledger.json').read_text())
        self.assertEqual(Decimal(ledger['2026-12-27']), Decimal('0.004'))
        feature = json.loads((self.intake / 'features' / 'factory-test-app-word-lengths.json').read_text())
        self.assertEqual((feature['budget_usd'], feature['max_attempts_per_task']), ('6.00', 2))
        self.assertEqual([i['idea_id'] for i in feature['ideas']], ['word-lengths'])
        self.assertNotIn('target_commit', feature['ideas'][0])  # Pinned only when it runs.
        import plan_approval
        self.assertEqual(result['approval_phrase'], plan_approval.approval_phrase(feature))
        self.assertEqual(list(self.intake.glob('*.json')), [])  # No per-task pending record.
        self.assertIn('owner_request', json.loads((self.intake / 'ideas' / 'factory-test-app-word-lengths.json').read_text()))
        body = planner.pull_request_body(result, 'https://example/comment')
        self.assertIn(result['approval_phrase'], body)

    def test_a_repeated_idea_gets_a_new_task_id(self):
        self.go()
        self.assertEqual(self.go()['task'], 'factory-test-app-word-lengths-2')

    def test_paused_over_budget_or_failed_reservation_calls_nothing(self):
        control = Path(self.tmp.name) / 'control.json'
        control.write_text(json.dumps({'kind': 'factory_owner_control_v1', 'paused': True}))
        self.assertEqual(self.go(control=control)['status'], 'PAUSED')
        (self.state / 'unattended-ledger.json').write_text(json.dumps({'2026-12-27': '5.90'}))
        self.assertEqual(self.go()['status'], 'BUDGET_REACHED')
        (self.state / 'unattended-ledger.json').write_text('{}')
        import subprocess
        with self.assertRaises(subprocess.CalledProcessError):
            self.go(git=Git(push_fails=True))
        self.assertEqual(self.calls, [])

    def test_a_failed_call_keeps_its_reservation_and_drafts_nothing(self):
        def broken(*args):
            raise RuntimeError('provider timeout')
        result = self.go(draft=broken)
        self.assertEqual(result['status'], 'DRAFT_FAILED')
        self.assertEqual(json.loads((self.state / 'unattended-ledger.json').read_text()), {'2026-12-27': '0.25'})
        self.assertEqual(list(self.intake.glob('*.json')), [])

    def test_an_unsafe_draft_is_rejected(self):
        bad = lambda *a: (idea(allowed_paths=['tests/factory-acceptance/x.test.mjs']), Decimal('0.01'))
        with self.assertRaises(ValueError):
            self.go(draft=bad)
        self.assertEqual(list(self.intake.glob('*.json')), [])

    def test_workflow_is_owner_only_and_never_approves_or_merges(self):
        text = (ROOT / '.github' / 'workflows' / 'factory-planner.yml').read_text()
        self.assertIn('github.event.comment.user.id == 214414801', text)
        self.assertIn('factory-drafts/$GITHUB_RUN_ID', text)
        for forbidden in ('/merge', 'Approve task', 'release_bonus_library', 'auto_merge'):
            self.assertNotIn(forbidden, text)


if __name__ == '__main__':
    unittest.main()


class PlanCommandTests(PlanTests):
    SQL = 'alter table public.bridge_pages add column if not exists youtube_url text;\n'

    def plan_draft(self, goal, snapshot, activation, stamp):
        from factory_runtime import idea_drafter
        self.calls.append(json.loads((self.state / 'unattended-ledger.json').read_text()))
        decision = {'ideas': [
            {'idea_id': 'video-column', 'objective': 'Add the video column', 'depends_on': [],
             'requirements': ['Add the migration'], 'allowed_paths': ['tests/video-column.test.mjs'],
             'builder_test': 'tests/video-column.test.mjs', 'migration_name': 'bridge_video',
             'migration_sql': self.SQL,
             'acceptance': [{'type': 'source_contains', 'path': 'tests/video-column.test.mjs', 'text': 'youtube_url'}]},
            {'idea_id': 'video-link', 'objective': 'Validate a video link', 'depends_on': ['video-column'],
             'requirements': ['Export videoId from src/video.mjs'], 'migration_name': '', 'migration_sql': '',
             'allowed_paths': ['src/video.mjs', 'tests/video-link.test.mjs'], 'builder_test': 'tests/video-link.test.mjs',
             'acceptance': [{'type': 'exports', 'module': 'src/video.mjs', 'names': ['videoId']}]}]}
        return idea_drafter.ideas_from_plan(decision, stamp=stamp, model='gpt-6.1-terra'), Decimal('0.03')

    def test_plan_command_drafts_ordered_tasks_with_an_exact_migration(self):
        result = self.go(body='Plan for factory-test-app: let users add a video link', draft=None)
        self.assertEqual(result['status'], 'DRAFTED')
        self.assertEqual(self.calls, [{'2026-12-27': '0.75'}])  # The plan cap is reserved first.
        self.assertEqual([t['task'] for t in result['tasks']],
                         ['factory-test-app-video-column', 'factory-test-app-video-link'])
        self.assertEqual(result['tasks'][1]['depends_on'], ['video-column'])
        path, sql = result['tasks'][0]['migration']
        self.assertEqual((path, sql), ('supabase/migrations/20261227120000_bridge_video.sql', self.SQL))
        feature = json.loads((self.intake / 'features' / f"{result['task']}.json").read_text())
        self.assertEqual((feature['budget_usd'], len(feature['ideas'])), ('12.00', 2))
        self.assertTrue(feature['ideas'][0]['schema_migration'])
        import plan_approval
        self.assertEqual(result['approval_phrase'], plan_approval.approval_phrase(feature))
        body = planner.pull_request_body(result, 'https://example/comment')
        self.assertIn('```sql', body)
        self.assertIn('run this SQL in Supabase', body)
        self.assertIn(result['approval_phrase'], body)

    def go(self, body='Idea for factory-test-app: word lengths', control=None, git=None, draft=None):
        if body.startswith('Plan'):
            return planner.plan(event(body), clone='unused', state_dir=self.state, runner_root=self.root,
                                control=control, now=NOW, plan_draft=self.plan_draft, snapshot=self.snapshot,
                                git=git or Git(), intake=self.intake)
        return super().go(body, control, git, draft)

    def test_unsafe_plans_are_rejected(self):
        from factory_runtime import idea_drafter
        from factory_state.model import StateError
        base = {'idea_id': 'x-step', 'objective': 'o', 'requirements': ['r'], 'allowed_paths': ['tests/x.test.mjs'],
                'builder_test': 'tests/x.test.mjs', 'depends_on': [], 'acceptance': []}
        for bad in ({'ideas': [dict(base, migration_name='m', migration_sql='drop table public.bridge_pages;')]},
                    {'ideas': [dict(base, migration_name='', migration_sql=''),
                               dict(base, idea_id='y-step', migration_name='late', migration_sql='select 1;')]},
                    {'ideas': [dict(base, migration_name='', migration_sql='', allowed_paths=['supabase/x.sql'])]},
                    {'ideas': [dict(base, migration_name='', migration_sql='')] * 2},
                    {'ideas': []}):
            with self.subTest(bad), self.assertRaises(StateError):
                idea_drafter.ideas_from_plan(bad, stamp='20261227120000')

    def test_plan_comments_parse(self):
        mode, project, goal = planner.command_from_event(event('Plan: add a video link'))
        self.assertEqual((mode, project['name'], goal), ('plan', 'bonus-library', 'add a video link'))
        text = (ROOT / '.github' / 'workflows' / 'factory-planner.yml').read_text()
        self.assertIn("startsWith(github.event.comment.body, 'Plan for ')", text)


class PlanDraftingProviderTests(unittest.TestCase):
    def test_plan_workload_schema_turn_and_invoker(self):
        from factory_runtime.openai_provider import OpenAIProviderPolicy, _decision_schema, _instructions
        from factory_runtime import idea_drafter
        schema = _decision_schema('plan_drafting')
        step = schema['properties']['ideas']['items']
        self.assertTrue({'depends_on', 'migration_name', 'migration_sql'} <= set(step['required']))
        self.assertIn('owner reviews the plan', _instructions('plan_drafting'))
        OpenAIProviderPolicy(live_enabled=False, workload='plan_drafting')
        snapshot = RepositorySnapshot('timbrydges/bonus-library', 'a' * 40, (
            RepositoryFile('supabase/migrations/20261130000000_a.sql', b'create table public.bridge_pages ();\n', False),
            RepositoryFile('src/lib/x.ts', b'export {};\n', False)))
        turn = idea_drafter.plan_drafting_turn('add a video link', snapshot)
        self.assertEqual(turn['kind'], 'factory_plan_drafting_v1')
        self.assertEqual(turn['migrations'][0]['path'], 'supabase/migrations/20261130000000_a.sql')
        import draft_idea
        planned = draft_idea.invoker('gpt-6.1-terra', '1.00', '5.00', 'plan_drafting')
        self.assertEqual((planned.policy.workload, planned.policy.max_output_tokens), ('plan_drafting', 16000))
