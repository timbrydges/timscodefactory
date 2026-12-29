"""Project-level approval: one owner phrase runs a whole plan within its budget. No network."""
from decimal import Decimal
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
sys.path.insert(0, str(ROOT / 'scripts'))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / f'{name}.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


plan_approval = load('plan_approval')
owner_loop = load('github_owner_loop')
from factory_runtime import task_intake  # noqa: E402

REPO = 'timbrydges/factory-test-app'


def idea(idea_id, module, **extra):
    return {'idea_id': idea_id, 'objective': f'Add {idea_id}', 'model': 'gpt-6.1-terra',
            'requirements': [f'Export {idea_id.replace("-", "")} from {module}'],
            'allowed_paths': [module, f'tests/{idea_id}.test.mjs'], 'builder_test': f'tests/{idea_id}.test.mjs',
            'acceptance': [{'type': 'exports', 'module': module, 'names': [idea_id.replace('-', '')]}], **extra}


def feature(**changes):
    value = {'feature_id': 'test-app-toolkit', 'repository': REPO, 'budget_usd': '6.00',
             'max_attempts_per_task': 2,
             'ideas': [idea('upper-words', 'src/upper.mjs'),
                       idea('lower-words', 'src/lower.mjs', depends_on=['upper-words'])]}
    value.update(changes)
    return value


def git(folder, *args):
    subprocess.run(['git', '-C', str(folder), *args], check=True, capture_output=True)


class PlanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.features, self.approvals, self.projects = (self.base / n for n in ('features', 'approvals', 'projects'))
        self.features.mkdir(); self.projects.mkdir()
        self.write(feature())
        self.clone = self.base / 'clone'
        self.clone.mkdir()
        git(self.clone, 'init', '-q', '-b', 'main')
        (self.clone / 'src').mkdir(); (self.clone / 'src' / 'text.mjs').write_text('export {};\n')
        self.commit_main()

    def write(self, value):
        (self.features / f"{value['feature_id']}.json").write_text(json.dumps(value))

    def commit_main(self):
        git(self.clone, 'add', '-A')
        git(self.clone, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '-m', 'main')
        git(self.clone, 'update-ref', 'refs/remotes/origin/main', 'HEAD')

    def approve(self):
        return plan_approval.approve('test-app-toolkit', plan_approval.approval_phrase(feature()),
                                     features=self.features, approvals=self.approvals)

    def materialize(self, results=None, costs=None, cap=Decimal('3.00')):
        return plan_approval.materialize({REPO: self.clone}, results=results or {}, costs=costs or {},
                                         attempt_cap=lambda spec: cap, features=self.features,
                                         approvals=self.approvals, projects_dir=self.projects)

    def test_one_phrase_binds_the_exact_plan(self):
        with self.assertRaises(ValueError):
            plan_approval.approve('test-app-toolkit', 'Approve plan test-app-toolkit 000000000000',
                                  features=self.features, approvals=self.approvals)
        record = self.approve()
        self.assertEqual((record['approved_by'], record['budget_usd']), ('tim_brydges', '6.00'))
        self.assertEqual(len(plan_approval.approved_plans(self.features, self.approvals)), 1)
        with self.assertRaises(FileExistsError):
            self.approve()
        self.write(feature(budget_usd='9.00'))  # Any edit to the plan needs a new phrase.
        self.assertEqual(plan_approval.approved_plans(self.features, self.approvals), [])

    def test_plan_limits_are_validated(self):
        for bad in (feature(budget_usd='0'), feature(budget_usd='31'), feature(budget_usd=6),
                    feature(budget_usd='NaN'), feature(max_attempts_per_task=5), feature(ideas=[]),
                    feature(repository='someone/else')):
            with self.subTest(bad), self.assertRaises(ValueError):
                plan_approval.validate_plan(bad)

    def test_unapproved_plans_write_nothing(self):
        self.assertEqual(self.materialize(), [])
        self.assertEqual(list(self.projects.iterdir()), [])

    def test_ready_tasks_run_under_the_plan_in_dependency_order(self):
        self.approve()
        report = self.materialize()
        self.assertEqual(report[0]['written'], ['factory-test-app-upper-words'])
        folder = self.projects / 'factory-test-app-upper-words'
        record = json.loads((folder / 'intake.json').read_text())
        task = json.loads((folder / 'task.json').read_text())
        self.assertTrue(task_intake.verify_approved(record, task))
        self.assertEqual(record['plan_approval']['feature_id'], 'test-app-toolkit')
        head = subprocess.run(['git', '-C', str(self.clone), 'rev-parse', 'HEAD'], capture_output=True,
                              text=True, check=True).stdout.strip()
        self.assertEqual(task['target_commit'], head)
        # Re-running in the same checkout redrafts its own task; the dependent task still waits.
        self.assertEqual(self.materialize()[0]['written'], ['factory-test-app-upper-words'])
        # Once the first task's acceptance test is on main, the next one is ready.
        path = self.clone / task_intake.acceptance_path('factory-test-app-upper-words')
        path.parent.mkdir(parents=True); path.write_text('// merged\n')
        self.commit_main()
        self.assertEqual(self.materialize()[0]['written'], ['factory-test-app-lower-words'])

    def test_a_dependent_task_reads_its_dependencies_source_and_knows_its_attempts(self):
        self.approve()
        (self.clone / 'src').mkdir(exist_ok=True)
        (self.clone / 'src' / 'upper.mjs').write_text('export function upperwords(s) { return s; }\n')
        path = self.clone / task_intake.acceptance_path('factory-test-app-upper-words')
        path.parent.mkdir(parents=True); path.write_text('// merged\n')
        self.commit_main()
        report = self.materialize(results={'factory-test-app-lower-words-001': 'STOPPED'},
                                  costs={'factory-test-app-lower-words-001': Decimal('0.01')})
        self.assertEqual(report[0]['written'], ['factory-test-app-lower-words'])
        folder = self.projects / 'factory-test-app-lower-words'
        record = json.loads((folder / 'intake.json').read_text())
        task = json.loads((folder / 'task.json').read_text())
        self.assertTrue(task_intake.verify_approved(record, task))
        self.assertEqual(record['task']['reference_paths'], ['src/upper.mjs'])
        self.assertEqual(record['plan_approval']['attempts_left'], 1)
        runner = load('unattended_runner')
        self.assertEqual(runner.plan_attempts_left(folder / 'intake.json'), 1)
        self.assertEqual(runner.plan_attempts_left(folder / 'missing.json'), 10 ** 6)
        record['plan_approval'].pop('attempts_left')
        (folder / 'intake.json').write_text(json.dumps(record))
        self.assertEqual(runner.plan_attempts_left(folder / 'intake.json'), 0)

    def test_a_merged_task_whose_files_grew_does_not_break_the_plan(self):
        self.approve()
        (self.clone / 'src').mkdir(exist_ok=True)
        (self.clone / 'src' / 'upper.mjs').write_text('x' * 200_000)  # Far past any input class.
        path = self.clone / task_intake.acceptance_path('factory-test-app-upper-words')
        path.parent.mkdir(parents=True); path.write_text('// merged\n')
        self.commit_main()
        report = self.materialize()[0]
        self.assertEqual(report['written'], ['factory-test-app-lower-words'])
        self.assertFalse(report['complete'])
        path = self.clone / task_intake.acceptance_path('factory-test-app-lower-words')
        path.write_text('// merged\n')
        self.commit_main()
        report = self.materialize()[0]
        self.assertEqual((report['written'], report['complete'], report['migrations']), ([], True, []))

    def test_a_plan_that_cannot_be_drafted_is_held_alone(self):
        self.approve()
        (self.clone / 'src').mkdir(exist_ok=True)
        (self.clone / 'src' / 'upper.mjs').write_text('x' * 200_000)  # Not merged: cannot be sized.
        self.commit_main()
        report = self.materialize()
        self.assertEqual(report[0]['written'], [])
        self.assertTrue(report[0]['held'][0]['reason'].startswith('plan cannot be drafted: '))

    def test_budget_and_attempt_limits_hold_tasks_for_the_owner(self):
        self.approve()
        report = self.materialize(costs={'factory-test-app-upper-words-001': Decimal('3.50')},
                                  results={'factory-test-app-upper-words-001': 'REJECTED'})
        self.assertEqual(report[0]['held'], [{'task': 'factory-test-app-upper-words', 'reason': 'plan budget reached'}])
        attempts = {'factory-test-app-upper-words-001': 'REJECTED', 'factory-test-app-upper-words-002': 'REJECTED'}
        report = self.materialize(results=attempts, costs={a: Decimal('0.02') for a in attempts})
        self.assertEqual(report[0]['held'][0]['reason'], 'attempt limit reached; needs the owner')
        self.assertEqual(list(self.projects.iterdir()), [])

    def test_two_ready_tasks_together_must_fit_the_budget(self):
        self.write(feature(ideas=[idea('upper-words', 'src/upper.mjs'), idea('lower-words', 'src/lower.mjs')]))
        plan_approval.approve('test-app-toolkit', plan_approval.approval_phrase(
            json.loads((self.features / 'test-app-toolkit.json').read_text())),
            features=self.features, approvals=self.approvals)
        report = self.materialize(cap=Decimal('4.00'))
        self.assertEqual(len(report[0]['written']), 1)
        self.assertEqual(report[0]['held'][0]['reason'], 'plan budget reached')

    def test_an_individually_approved_task_is_left_alone(self):
        self.approve()
        (self.projects / 'factory-test-app-upper-words').mkdir()
        (self.projects / 'factory-test-app-upper-words' / 'intake.json').write_text('{"status": "APPROVED"}')
        report = self.materialize()
        self.assertEqual(report[0]['held'][0]['reason'], 'already approved individually')

    def test_plan_approval_time_is_when_the_approval_reached_main(self):
        calls = []
        def run(args, **kw):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0, stdout='2026-12-28T10:00:00+00:00\n')
        record = {'plan_approval': {'feature_id': 'test-app-toolkit'}}
        self.assertEqual(plan_approval.approval_time(record, run), '2026-12-28T10:00:00+00:00')
        self.assertEqual(calls[0][-1], 'factory/intake/plan-approvals/test-app-toolkit.json')
        self.assertIsNone(plan_approval.approval_time({'plan_approval': {'feature_id': '../x'}}, run))


class CleanCheckoutTests(unittest.TestCase):
    def test_only_plan_written_folders_are_excluded_from_the_clean_tree_check(self):
        cloud_runner = load('cloud_runner')
        with tempfile.TemporaryDirectory() as folder:
            git(folder, 'init', '-q')
            for name in ('factory-test-app-upper-words', 'other'):
                Path(folder, 'factory', 'projects', name).mkdir(parents=True)
                Path(folder, 'factory', 'projects', name, 'task.json').write_text('{}')
            cloud_runner.exclude_run_written(['factory-test-app-upper-words', '../x'], root=folder)
            cloud_runner.exclude_run_written(['factory-test-app-upper-words'], root=folder)
            status = subprocess.run(['git', '-C', folder, 'status', '--porcelain', '-uall'],
                                    capture_output=True, text=True, check=True).stdout
            self.assertEqual(status.strip(), '?? factory/projects/other/task.json')
            exclude = Path(folder, '.git', 'info', 'exclude').read_text()
            self.assertEqual(exclude.count('/factory/projects/factory-test-app-upper-words/'), 1)
            self.assertNotIn('../x', exclude)


class OwnerLoopTests(unittest.TestCase):
    def event(self, body):
        return {'action': 'created', 'repository': {'full_name': 'timbrydges/timscodefactory'},
                'issue': {'pull_request': {'url': 'x'}}, 'comment': {'body': body, 'user': {'id': 214414801, 'type': 'User'}}}

    def test_plan_phrase_records_a_plan_approval(self):
        seen = []
        result = owner_loop.approve_comment(self.event('Approve plan test-app-toolkit 0123456789ab'),
                                            approve_plan=lambda f, p: seen.append((f, p)) or {'budget_usd': '6.00'})
        self.assertEqual(seen, [('test-app-toolkit', 'Approve plan test-app-toolkit 0123456789ab')])
        self.assertEqual(result['status'], 'PLAN_APPROVED')

    def test_per_task_drafting_skips_plans(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, 'p.json').write_text(json.dumps(feature()))
            self.assertEqual(owner_loop.draft({REPO: 'unused'}, features=folder), [])

    def test_approval_workflow_takes_plan_phrases(self):
        text = (ROOT / '.github' / 'workflows' / 'factory-owner-approval.yml').read_text()
        self.assertIn("startsWith(github.event.comment.body, 'Approve plan ')", text)
        runner = (ROOT / '.github' / 'workflows' / 'factory-cloud-runner.yml').read_text()
        self.assertIn('git clean -fdqx factory/projects', runner)


if __name__ == '__main__':
    unittest.main()


class FactoryCommitTests(unittest.TestCase):
    def test_plan_attempts_count_only_on_the_current_factory_commit(self):
        cloud_runner = load('cloud_runner')
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, 'a-001.json').write_text(json.dumps({'factory_commit': 'old'}))
            Path(folder, 'a-002.json').write_text('not json')
            self.assertEqual(cloud_runner.factory_commits(folder), {'a-001': 'old', 'a-002': None})
            self.assertEqual(cloud_runner.factory_commits(Path(folder) / 'missing'), {})
