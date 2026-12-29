"""Gated auto-merge of Factory PRs into bonus-library main. Fake GitHub; no network."""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('auto_merge', ROOT / 'scripts' / 'auto_merge.py')
am = importlib.util.module_from_spec(spec); spec.loader.exec_module(am)

DIGEST = 'sha256:' + 'ab' * 32
SHA = 'c' * 40


def result(**changes):
    value = {'outcome': {'status': 'TICK_COMPLETED',
                         'result': {'status': 'REVIEW_ACCEPTED', 'artifact_digest': DIGEST}},
             'stages': {'builder': {'state': 'COMPLETED'}, 'reviewer': {'verdict': 'APPROVE'},
                        'qa': {'verdict': 'APPROVE'}},
             'tests': 'TESTS_PASSED_REVIEW_REQUIRED', 'uncertain_max_usd': '0'}
    value.update(changes)
    return value


class FakeGitHub:
    def __init__(self, *, commits=None, runs=None, statuses=None, mergeable=True, merge=(200, {'merged': True, 'sha': 'm' * 40}),
                 pulls=None, checks_code=200, actions_code=200, status_code=200):
        self.checks_code, self.actions_code, self.status_code = checks_code, actions_code, status_code
        message = f'Objective\n\nFactory attempt new-task-001; reviewer verdict APPROVE.\nArtifact: {DIGEST}\nReview input: x\n'
        self.commits = [{'sha': SHA, 'commit': {'message': message}}] if commits is None else commits
        self.runs = [{'name': 'build', 'status': 'completed', 'conclusion': 'success'}] if runs is None else runs
        self.statuses = [] if statuses is None else statuses
        self.mergeable, self.merge = mergeable, merge
        self.pulls = [pr()] if pulls is None else pulls
        self.calls = []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path.startswith('pulls?'):
            return 200, self.pulls
        if path.endswith('/commits?per_page=5'):
            return 200, self.commits
        if path.endswith('/check-runs?per_page=100'):
            return self.checks_code, {'check_runs': self.runs}
        if path.startswith('actions/runs?head_sha='):
            return self.actions_code, {'workflow_runs': [dict(r, head_sha=SHA) for r in self.runs]}
        if path.endswith('/status'):
            return self.status_code, {'statuses': self.statuses}
        if method == 'PUT':
            return self.merge
        if method == 'POST':
            return 201, {}
        if path.startswith('pulls/'):
            return 200, {'mergeable': self.mergeable, 'head': {'sha': SHA}}
        raise AssertionError(path)


def pr(ref='factory/new-task-001', **changes):
    value = {'number': 81, 'title': 'Objective', 'draft': False, 'base': {'ref': 'main'},
             'head': {'ref': ref, 'sha': SHA, 'repo': {'full_name': 'timbrydges/bonus-library'}}}
    value.update(changes)
    return value


class AutoMergeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = Path(self.tmp.name)
        (self.state / 'results').mkdir()
        self.write(result())
        self.activation = {'auto_merge': True}

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, value):
        (self.state / 'results' / 'new-task-001.json').write_text(json.dumps(value))

    def go(self, github, **kw):
        kw.setdefault('repositories', ['timbrydges/bonus-library'])
        return am.run(github, state_dir=self.state, activation=self.activation,
                      control=kw.pop('control', {'paused': False}), sleep=lambda s: None, **kw)

    def merged(self, github):
        return [c for c in github.calls if c[0] == 'PUT']

    def test_fully_gated_pr_is_squash_merged_at_its_exact_head(self):
        github = FakeGitHub()
        report = self.go(github)
        self.assertEqual(report['pull_requests'][0]['verdict'], 'MERGED')
        method, path, body = self.merged(github)[0]
        self.assertEqual((path, body['sha'], body['merge_method']), ('pulls/81/merge', SHA, 'squash'))
        self.assertTrue(any(c[0] == 'POST' and 'Production is unchanged' in c[2]['body'] for c in github.calls))

    def test_off_unless_the_owner_enabled_it_and_stopped_when_paused(self):
        for activation in (None, {}, {'auto_merge': False}):
            self.activation = activation
            self.assertEqual(self.go(FakeGitHub())['status'], 'OFF')
        self.activation = {'auto_merge': True}
        for control in ({'paused': True}, None, {}):
            github = FakeGitHub()
            self.assertEqual(self.go(github, control=control)['status'], 'PAUSED')
            self.assertEqual(github.calls, [])

    def test_attempt_evidence_must_be_complete(self):
        cases = {
            'review': result(outcome={'status': 'TICK_COMPLETED', 'result': {'status': 'REVIEW_REJECTED',
                                                                            'artifact_digest': DIGEST}}),
            'reviewer': result(stages={'reviewer': {'verdict': 'REQUEST_CHANGES'}}),
            'qa': result(stages={'reviewer': {'verdict': 'APPROVE'}, 'qa': {'verdict': 'REQUEST_CHANGES'}}),
            'tests': result(tests='TESTS_FAILED'),
            'cost': result(uncertain_max_usd='0.10'),
        }
        for name, value in cases.items():
            with self.subTest(name):
                self.write(value)
                github = FakeGitHub()
                self.assertEqual(self.go(github)['pull_requests'][0]['verdict'], 'HOLD')
                self.assertEqual(self.merged(github), [])
        (self.state / 'results' / 'new-task-001.json').unlink()
        self.assertIn('no readable attempt result', self.go(FakeGitHub())['pull_requests'][0]['reason'])

    def test_pr_must_be_exactly_the_published_commit(self):
        extra = {'sha': 'd' * 40, 'commit': {'message': 'more'}}
        base = FakeGitHub().commits[0]
        for commits in ([base, extra], [{'sha': SHA, 'commit': {'message': 'Artifact: sha256:other\n'}}],
                        [{'sha': 'e' * 40, 'commit': base['commit']}]):
            github = FakeGitHub(commits=commits)
            self.assertEqual(self.go(github)['pull_requests'][0]['verdict'], 'HOLD')
            self.assertEqual(self.merged(github), [])

    def test_ci_must_be_green_and_waits_while_running(self):
        red = FakeGitHub(runs=[{'name': 'build', 'status': 'completed', 'conclusion': 'failure'}])
        self.assertIn('CI not green: build', self.go(red)['pull_requests'][0]['reason'])
        vercel = FakeGitHub(statuses=[{'context': 'Vercel', 'state': 'failure'}])
        self.assertEqual(self.go(vercel)['pull_requests'][0]['verdict'], 'HOLD')
        running = FakeGitHub(runs=[{'name': 'build', 'status': 'in_progress'}])
        self.assertEqual(self.go(running)['pull_requests'][0]['verdict'], 'PENDING')
        none = FakeGitHub(runs=[])
        self.assertEqual(self.go(none)['pull_requests'][0]['verdict'], 'PENDING')
        for github in (red, vercel, running, none):
            self.assertEqual(self.merged(github), [])

    def test_without_checks_access_the_commits_actions_runs_decide(self):
        github = FakeGitHub(checks_code=403)
        self.assertEqual(self.go(github)['pull_requests'][0]['verdict'], 'MERGED')
        red = FakeGitHub(checks_code=403, runs=[{'name': 'ci', 'status': 'completed', 'conclusion': 'failure'}])
        self.assertIn('CI not green: ci', self.go(red)['pull_requests'][0]['reason'])
        blind = FakeGitHub(checks_code=403, actions_code=403)
        self.assertIn('Actions: read', self.go(blind)['pull_requests'][0]['reason'])
        no_status = FakeGitHub(status_code=403)
        self.assertIn('Commit statuses: read', self.go(no_status)['pull_requests'][0]['reason'])
        for g in (red, blind, no_status):
            self.assertEqual(self.merged(g), [])

    def test_wait_polls_until_ci_finishes(self):
        github = FakeGitHub(runs=[{'name': 'build', 'status': 'in_progress'}])
        sleeps = []
        def sleep(seconds):
            sleeps.append(seconds)
            github.runs = [{'name': 'build', 'status': 'completed', 'conclusion': 'success'}]
        report = am.run(github, state_dir=self.state, activation=self.activation, control={'paused': False},
                        wait=600, sleep=sleep, repositories=['timbrydges/bonus-library'])
        self.assertEqual(sleeps, [60])
        self.assertEqual(report['pull_requests'][0]['verdict'], 'MERGED')

    def test_other_branches_drafts_forks_and_retired_tasks_are_left_alone(self):
        prs = [pr(ref='feat/factory-pagination'), pr(draft=True),
               pr(head={'ref': 'factory/new-task-001', 'sha': SHA, 'repo': {'full_name': 'someone/fork'}}),
               pr(base={'ref': 'release'})]
        github = FakeGitHub(pulls=prs)
        report = self.go(github)
        self.assertEqual([p['verdict'] for p in report['pull_requests']], ['HOLD', 'HOLD', 'HOLD'])
        self.assertEqual(self.merged(github), [])
        self.activation = {'auto_merge': True, 'retired': ['bonus-library-new-task']}
        self.assertEqual(self.go(FakeGitHub())['pull_requests'][0]['reason'], 'task is retired')

    def test_every_registered_project_is_checked_with_its_own_repository(self):
        (self.state / 'results' / 'factory-test-app-word-count-001.json').write_text(json.dumps(result()))
        test_app = FakeGitHub(pulls=[pr(ref='factory/factory-test-app-word-count-001',
                                        head={'ref': 'factory/factory-test-app-word-count-001', 'sha': SHA,
                                              'repo': {'full_name': 'timbrydges/factory-test-app'}})])
        bonus = FakeGitHub(pulls=[])
        class Router:
            def for_repository(self, repository):
                # Any other registered project has no pull requests here.
                return {'timbrydges/bonus-library': bonus, 'timbrydges/factory-test-app': test_app}.get(
                    repository, FakeGitHub(pulls=[]))
        report = am.run(Router(), state_dir=self.state, activation=self.activation, control={'paused': False},
                        sleep=lambda s: None)
        [entry] = report['pull_requests']
        self.assertEqual((entry['repository'], entry['verdict']), ('timbrydges/factory-test-app', 'MERGED'))
        self.assertEqual(len(self.merged(test_app)), 1)

    def test_an_attempt_is_never_merged_into_another_project(self):
        github = FakeGitHub(pulls=[pr(ref='factory/new-task-001')])
        report = self.go(github, repositories=['timbrydges/factory-test-app'])
        self.assertIn(report['pull_requests'][0]['reason'], ('not from the project repository into main',
                                                             'attempt belongs to another project'))
        github = FakeGitHub(pulls=[pr(head={'ref': 'factory/new-task-001', 'sha': SHA,
                                            'repo': {'full_name': 'timbrydges/factory-test-app'}})])
        report = self.go(github, repositories=['timbrydges/factory-test-app'])
        self.assertEqual(report['pull_requests'][0]['reason'], 'attempt belongs to another project')
        self.assertEqual(self.merged(github), [])

    def test_refused_or_unmergeable_merge_is_held(self):
        self.assertEqual(self.go(FakeGitHub(mergeable=False))['pull_requests'][0]['verdict'], 'HOLD')
        refused = self.go(FakeGitHub(merge=(405, {'message': 'Repository rule violations found'})))
        self.assertIn('merge refused (HTTP 405): Repository rule', refused['pull_requests'][0]['reason'])

    def test_activation_flag_must_be_boolean(self):
        from cloud_runner import read_cloud_activation
        from datetime import datetime, timezone
        record = json.loads((ROOT / 'factory' / 'runner' / 'cloud-activation.json').read_text())
        now = datetime(2026, 12, 27, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'a.json'
            for value, ok in ((True, True), (False, True), ('yes', False)):
                path.write_text(json.dumps({**record, 'auto_merge': value}))
                if ok:
                    self.assertEqual(read_cloud_activation(path, now)['auto_merge'], value)
                else:
                    with self.assertRaises(ValueError):
                        read_cloud_activation(path, now)


if __name__ == '__main__':
    unittest.main()


class ChainRunTests(unittest.TestCase):
    def test_merged_count_reads_the_printed_report(self):
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'merged.json'
            path.write_text(json.dumps({'status': 'CHECKED', 'pull_requests': [
                {'verdict': 'MERGED'}, {'verdict': 'HOLD'}, {'verdict': 'MERGED'}]}))
            self.assertEqual(am.merged_count(path), 2)
            path.write_text('not json')
            self.assertEqual(am.merged_count(path), 0)
            self.assertEqual(am.merged_count(Path(folder) / 'missing.json'), 0)

    def test_workflow_chains_only_after_a_merge(self):
        text = (ROOT / '.github' / 'workflows' / 'factory-cloud-runner.yml').read_text()
        step = text.split('Chain the next run')[1].split('- name:')[0]
        self.assertIn('if [ "$merged" -gt 0 ]', step)
        self.assertIn('actions/workflows/factory-cloud-runner.yml/dispatches', step)
        self.assertIn('actions: write', text)
