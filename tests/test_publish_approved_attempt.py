import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from factory_state.scope import canonical
from factory_runtime.worker import digest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('publish_attempt', ROOT/'scripts'/'publish_approved_attempt.py')
pub = importlib.util.module_from_spec(spec); spec.loader.exec_module(pub)


def run(cwd, *args):
    return subprocess.run(['git', '-C', str(cwd), '-c', 'user.name=T', '-c', 'user.email=t@example.invalid',
                           '-c', 'commit.gpgsign=false', *args], check=True, capture_output=True, text=True).stdout


class PublishTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        seed = self.base/'seed'; seed.mkdir()
        run(seed, 'init', '-q', '-b', 'main')
        (seed/'src').mkdir(); (seed/'src'/'page.tsx').write_text('const size = 10;\n')
        (seed/'tests'/'factory-acceptance').mkdir(parents=True)
        (seed/'tests'/'factory-acceptance'/'old.test.mjs').write_text('old\n')
        run(seed, 'add', '.'); run(seed, 'commit', '-qm', 'base')
        self.commit = run(seed, 'rev-parse', 'HEAD').strip()
        self.origin = self.base/'origin.git'
        subprocess.run(['git', 'clone', '-q', '--bare', str(seed), str(self.origin)], check=True)
        self.proposal = {'type': 'apply_edits', 'summary': 'Page', 'edits': []}
        self.changes = [{'path': 'src/page.tsx', 'before': 'const size = 10;\n', 'after': 'const size = 20;\n'},
                        {'path': 'tests/page.test.mjs', 'before': None, 'after': 'test\n'}]
        self.attempt = self.base/'attempt'; self.attempt.mkdir()
        self.write()
        outer = self
        class LocalGit(pub.Git):
            def __call__(self, *args, capture=False):
                args = ['file://' + str(outer.origin) if a.startswith('https://github.com/') else a for a in args]
                return subprocess.run(['git', '-C', str(self.directory), '-c', 'user.name=Owner',
                    '-c', 'user.email=owner@example.invalid', '-c', 'commit.gpgsign=false',
                    '-c', 'core.autocrlf=false', *args], check=True, text=True,
                    capture_output=capture).stdout
        self.git = LocalGit

    def write(self, **overrides):
        packet = {'kind': 'factory_task_review_v1', 'repository': 'timbrydges/bonus-library',
                  'target_commit': self.commit, 'specification': {'objective': 'Browse older items'},
                  'candidate_decision_digest': digest(canonical(self.proposal)), 'changes': self.changes}
        packet.update(overrides.pop('packet', {}))
        review = digest(canonical(packet))
        decision = {'review_input_digest': review, 'verdict': overrides.pop('verdict', 'APPROVE'), 'findings': []}
        artifact = {'kind': 'development_attempt_v1', 'proposal': self.proposal,
                    'review_packet': {**packet, 'review_input_digest': review}, 'review_decision': decision,
                    'result': {'status': 'REVIEW_ACCEPTED', 'review_input_digest': review,
                               'review_decision_digest': digest(canonical(decision))},
                    'authoritative': False, 'release_authorized': False}
        artifact.update(overrides)
        self.raw = json.dumps(artifact).encode()
        (self.attempt/'attempt.json').write_bytes(self.raw)

    def publish(self, results=None):
        work = tempfile.mkdtemp(dir=self.base)
        return pub.publish(attempt_dir=self.attempt, attempt_id='pagination-005', results_file=results,
                           workdir=work, git_factory=self.git, out=lambda line: None)

    def test_pushes_exact_approved_contents_to_new_branch_only(self):
        result = self.publish()
        self.assertEqual(result['branch'], 'factory/pagination-005')
        self.assertIn('/compare/', result['url'])
        tree = run(self.origin, 'show', 'factory/pagination-005:src/page.tsx')
        self.assertEqual(tree, 'const size = 20;\n')
        self.assertEqual(run(self.origin, 'show', 'factory/pagination-005:tests/page.test.mjs'), 'test\n')
        self.assertEqual(run(self.origin, 'rev-parse', 'main').strip(), self.commit)
        self.assertIn('reviewer verdict APPROVE', run(self.origin, 'log', '-1', '--format=%B', 'factory/pagination-005'))

    def test_fetches_a_pinned_commit_only_reachable_from_a_pull_request_ref(self):
        seed = self.base/'seed'
        run(seed, 'checkout', '-q', '-b', 'factory/helpers')
        (seed/'src'/'page.tsx').write_text('const size = 10;\n// helpers\n')
        run(seed, 'commit', '-qam', 'helpers')
        pinned = run(seed, 'rev-parse', 'HEAD').strip()
        run(seed, 'push', '-q', str(self.origin), f'{pinned}:refs/pull/51/head')
        self.changes = [{'path': 'src/page.tsx', 'before': 'const size = 10;\n// helpers\n',
                         'after': 'const size = 30;\n'}]
        self.write(packet={'target_commit': pinned})
        result = self.publish()
        self.assertEqual(run(self.origin, 'show', 'factory/pagination-005:src/page.tsx'), 'const size = 30;\n')
        self.assertEqual(run(self.origin, 'rev-parse', 'factory/pagination-005^').strip(), pinned)
        self.assertEqual(result['branch'], 'factory/pagination-005')

    def test_commit_carries_stage_evidence_that_the_ledger_reads_back(self):
        journal = {'builder': ('openai', 'gpt-6.1-terra', {'type': 'apply_edits'}, '0.0117'),
                   'reviewer': ('anthropic', 'claude-opus-5-5', {'verdict': 'APPROVE'}, '0.0503'),
                   'qa': ('google', 'gemini-3.8-flash', {'verdict': 'APPROVE'}, '0.0114')}
        for stage, (provider, model, proposal, cost) in journal.items():
            (self.attempt / f'{stage}.completed.json').write_text(json.dumps(
                {'provider_family': provider, 'model_id': model, 'proposal': proposal, 'cost_usd': cost}))
        self.publish()
        body = run(self.origin, 'log', '-1', '--format=%B', 'factory/pagination-005')
        self.assertIn('Factory-Total-USD: 0.0734', body)
        spec = importlib.util.spec_from_file_location('ledger', ROOT/'scripts'/'delivery_ledger.py')
        ledger = importlib.util.module_from_spec(spec); spec.loader.exec_module(ledger)
        [record] = ledger.deliveries(ledger.history(self.origin, 'factory/pagination-005'))
        self.assertEqual(record['attempt'], 'pagination-005')
        self.assertEqual(record['providers'], ['anthropic', 'google', 'openai'])
        self.assertEqual([s['outcome'] for s in record['stages']], ['apply_edits', 'APPROVE', 'APPROVE'])
        self.assertEqual(ledger.summary([record]), {'deliveries': 1, 'with_cost_evidence': 1,
                                                    'total_usd': '0.0734', 'three_provider_reviews': 1})

    def test_pull_request_is_opened_with_the_evidence_or_falls_back_to_the_compare_link(self):
        calls, lines = [], []
        def opener(**kwargs):
            calls.append(kwargs); return 'https://github.com/timbrydges/bonus-library/pull/99'
        work = tempfile.mkdtemp(dir=self.base)
        result = pub.publish(attempt_dir=self.attempt, attempt_id='pagination-005', workdir=work,
                             git_factory=self.git, out=lines.append, open_pr=opener)
        self.assertEqual(result['url'], 'https://github.com/timbrydges/bonus-library/pull/99')
        [call] = calls
        self.assertEqual((call['head'], call['title']), ('factory/pagination-005', 'Browse older items'))
        self.assertEqual(call['repository'], 'timbrydges/bonus-library')
        self.assertIn('Factory-Total-USD:', call['body'])
        self.assertIn('The Factory never deploys.', call['body'])
        def broken(**kwargs): raise OSError('offline')
        self.write(packet={'specification': {'objective': 'Second'}})
        result = pub.publish(attempt_dir=self.attempt, attempt_id='pagination-006',
                             workdir=tempfile.mkdtemp(dir=self.base), git_factory=self.git,
                             out=lines.append, open_pr=broken)
        self.assertIn('/compare/', result['url'])

    def test_pull_request_helper_uses_the_owner_login_without_exposing_it(self):
        import io
        class Response(io.BytesIO):
            def __enter__(self): return self
            def __exit__(self, *a): return False
        sent = []
        def urlopen(request, timeout):
            sent.append(request)
            return Response(json.dumps({'html_url': 'https://github.com/timbrydges/bonus-library/pull/7'}).encode())
        filled = lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout='protocol=https\nhost=github.com\nusername=tim\npassword=gho_secret123\n')
        url = pub.github_pull_request(title='T', head='factory/x', body='B', runner=filled, urlopen=urlopen)
        self.assertEqual(url, 'https://github.com/timbrydges/bonus-library/pull/7')
        self.assertEqual(sent[0].full_url, 'https://api.github.com/repos/timbrydges/bonus-library/pulls')
        self.assertEqual(json.loads(sent[0].data)['base'], 'main')
        nologin = lambda *a, **k: subprocess.CompletedProcess(a, 1, stdout='')
        self.assertIsNone(pub.github_pull_request(title='T', head='h', body='B', runner=nologin, urlopen=urlopen))
        self.assertEqual(len(sent), 1)

    def test_contract_acceptance_tests_are_published_unchanged(self):
        content = "import test from 'node:test';\n"
        self.write(packet={'specification': {'objective': 'Browse', 'acceptance_tests': [
            {'path': 'tests/factory-acceptance/a.test.mjs', 'content': content}]}})
        self.publish()
        self.assertEqual(run(self.origin, 'show', 'factory/pagination-005:tests/factory-acceptance/a.test.mjs'), content)

    def test_superseded_acceptance_tests_are_deleted(self):
        old = 'tests/factory-acceptance/old.test.mjs'
        self.write(packet={'specification': {'objective': 'Switch', 'superseded_acceptance_tests': [old]}})
        self.publish()
        files = run(self.origin, 'ls-tree', '-r', '--name-only', 'factory/pagination-005')
        self.assertNotIn(old, files)
        self.assertIn(old, run(self.origin, 'ls-tree', '-r', '--name-only', 'main'))

    def test_superseded_path_must_exist(self):
        self.write(packet={'specification': {'objective': 'Switch',
            'superseded_acceptance_tests': ['tests/factory-acceptance/missing.test.mjs']}})
        with self.assertRaises(ValueError):
            self.publish()
        self.assertNotIn('factory/', run(self.origin, 'branch', '--list'))

    def test_existing_branch_is_never_overwritten(self):
        self.publish()
        with self.assertRaises(ValueError):
            self.publish()

    def test_unapproved_or_tampered_artifacts_never_clone(self):
        cases = [dict(verdict='REJECT'), dict(packet={'repository': 'other/repo'}),
                 dict(release_authorized=True), dict(packet={'changes': [{'path': '../x', 'before': None, 'after': 'x'}]})]
        for case in cases:
            with self.subTest(case=case):
                self.write(**case)
                with self.assertRaises(ValueError):
                    self.publish()
        self.write()
        artifact = json.loads(self.raw); artifact['review_packet']['changes'][0]['after'] = 'evil\n'
        (self.attempt/'attempt.json').write_text(json.dumps(artifact))
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(run(self.origin, 'branch', '--list', 'factory/*').strip(), '')

    def test_recorded_result_digest_must_match(self):
        results = self.base/'result.json'
        results.write_text(json.dumps({'outcome': {'status': 'TICK_COMPLETED', 'result': {'artifact_digest': 'sha256:' + '0'*64}}}))
        with self.assertRaises(ValueError):
            self.publish(results)
        results.write_text(json.dumps({'outcome': {'status': 'TICK_COMPLETED', 'result': {'artifact_digest': digest(self.raw)}}}))
        self.assertEqual(self.publish(results)['status'], 'PUSHED')

    def test_changed_base_file_stops_before_push(self):
        self.changes[0]['before'] = 'something else\n'
        self.write()
        with self.assertRaises(ValueError):
            self.publish()
        self.assertEqual(run(self.origin, 'branch', '--list', 'factory/*').strip(), '')

    def test_cli_requires_owner_authorization(self):
        import contextlib, io
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            pub.main(['--attempt-id', 'pagination-005'])


if __name__ == '__main__':
    unittest.main()
