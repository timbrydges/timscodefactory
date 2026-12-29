"""One-comment plan approval: merge only that plan's drafts PR, pinned to the approval commit."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('approval_merge', ROOT / 'scripts' / 'approval_merge.py')
approval_merge = importlib.util.module_from_spec(spec); spec.loader.exec_module(approval_merge)

HEAD = 'a' * 40
PLAN = 'factory-test-app-reverse-word-order'
REPO = {'full_name': 'timbrydges/timscodefactory'}


def pull(**changes):
    value = {'state': 'open', 'draft': False, 'merged': False,
             'head': {'ref': 'factory-drafts/123', 'sha': HEAD, 'repo': REPO},
             'base': {'ref': 'main', 'repo': REPO}}
    value.update(changes)
    return value


FILES = [{'filename': f'factory/intake/features/{PLAN}.json'}, {'filename': f'factory/intake/ideas/{PLAN}.json'},
         {'filename': f'factory/intake/plan-approvals/{PLAN}.json'}, {'filename': 'MANIFEST.sha256'}]


class FakeGitHub:
    def __init__(self, pull_value=None, files=None, merge=(200, {'merged': True, 'sha': 'b' * 40})):
        self.pull, self.files, self.merge, self.calls = pull_value or pull(), FILES if files is None else files, merge, []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        if path.endswith('/merge'):
            return self.merge
        return (200, self.files) if '/files' in path else (200, self.pull)


class GateTests(unittest.TestCase):
    def test_merges_only_the_plans_own_pr_at_the_approval_commit(self):
        github = FakeGitHub()
        result = approval_merge.run(github, number=681, plan=PLAN, head=HEAD)
        self.assertEqual(result['status'], 'MERGED')
        method, path, body = github.calls[-1]
        self.assertEqual((method, path, body['sha'], body['merge_method']), ('PUT', 'pulls/681/merge', HEAD, 'squash'))

    def test_waits_briefly_for_github_to_report_the_approval_commit(self):
        stale = pull(head={'ref': 'factory-drafts/123', 'sha': 'c' * 40, 'repo': REPO})
        github, naps = FakeGitHub(stale), []
        def nap(seconds):
            naps.append(seconds)
            if len(naps) == 2:
                github.pull = pull()  # GitHub catches up with the push.
        self.assertEqual(approval_merge.run(github, number=1, plan=PLAN, head=HEAD, sleep=nap)['status'], 'MERGED')
        self.assertEqual(naps, [5, 5])
        github, naps = FakeGitHub(stale), []
        result = approval_merge.run(github, number=1, plan=PLAN, head=HEAD, sleep=naps.append)
        self.assertEqual((result['status'], len(naps)), ('HELD', 11))
        self.assertFalse(any(c[0] == 'PUT' for c in github.calls))

    def test_anything_else_is_held(self):
        cases = {
            'head moved': pull(head={'ref': 'factory-drafts/123', 'sha': 'c' * 40, 'repo': REPO}),
            'other branch': pull(head={'ref': 'feature/x', 'sha': HEAD, 'repo': REPO}),
            'fork': pull(head={'ref': 'factory-drafts/123', 'sha': HEAD, 'repo': {'full_name': 'x/y'}}),
            'closed': pull(state='closed'),
            'not main': pull(base={'ref': 'dev', 'repo': REPO}),
        }
        for name, value in cases.items():
            with self.subTest(name):
                github = FakeGitHub(value)
                self.assertEqual(approval_merge.run(github, number=1, plan=PLAN, head=HEAD, sleep=lambda s: None)['status'], 'HELD')
                self.assertFalse(any(c[0] == 'PUT' for c in github.calls))
        for name, files in {'code change': FILES + [{'filename': 'scripts/x.py'}],
                            'another plan': FILES + [{'filename': 'factory/intake/features/other.json'}],
                            'no approval record': FILES[:2],
                            'task record': FILES + [{'filename': 'factory/projects/x/task.json'}]}.items():
            with self.subTest(name):
                github = FakeGitHub(files=files)
                self.assertEqual(approval_merge.run(github, number=1, plan=PLAN, head=HEAD, sleep=lambda s: None)['status'], 'HELD')
        self.assertEqual(approval_merge.gate(pull(), FILES, plan='../x', head=HEAD), 'plan id and approval commit required')

    def test_refused_merge_and_missing_token_hold(self):
        github = FakeGitHub(merge=(405, {'message': 'Repository rule violations found'}))
        self.assertIn('merge refused', approval_merge.run(github, number=1, plan=PLAN, head=HEAD)['reason'])
        import contextlib, io, os
        os.environ.pop('FACTORY_APPROVAL_MERGE_TOKEN', None)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            approval_merge.main(['--pull', '1', '--plan', PLAN, '--head', HEAD])
        self.assertIn('no merge token configured', out.getvalue())

    def test_workflow_merges_plans_only_with_mains_code(self):
        text = (ROOT / '.github' / 'workflows' / 'factory-owner-approval.yml').read_text()
        step = text.split('Merge the plan')[1]
        self.assertIn('secrets.FACTORY_APPROVAL_MERGE_TOKEN', step)
        self.assertIn('git checkout --quiet --detach origin/main', step)
        self.assertIn('Per-task approvals are merged by the owner', step)


if __name__ == '__main__':
    unittest.main()
