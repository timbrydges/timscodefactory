"""GitHub owner loop: only the owner's exact phrase on a drafts PR records an approval. No network."""
import importlib.util
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('github_owner_loop', ROOT / 'scripts' / 'github_owner_loop.py')
loop = importlib.util.module_from_spec(spec); spec.loader.exec_module(loop)

PHRASE = 'Approve task bonus-library-bridge-claim-page 0123456789ab'


def event(**overrides):
    value = {'action': 'created', 'repository': {'full_name': 'timbrydges/timscodefactory'},
             'issue': {'number': 9, 'pull_request': {'url': 'x'}},
             'comment': {'body': PHRASE, 'user': {'id': 214414801, 'type': 'User', 'login': 'timbrydges'}}}
    for key, item in overrides.items():
        if isinstance(item, dict) and isinstance(value.get(key), dict):
            value[key] = {**value[key], **item}
        else:
            value[key] = item
    return value


class OwnerLoopTests(unittest.TestCase):
    def test_owner_phrase_on_a_pull_request_is_accepted(self):
        self.assertEqual(loop.approval_from_event(event()), ('bonus-library-bridge-claim-page', PHRASE))
        self.assertEqual(loop.approval_from_event(event(comment={'body': f'  {PHRASE}\r\n'}))[1], PHRASE)

    def test_everything_else_is_refused(self):
        cases = {
            'edited': event(action='edited'),
            'other user': event(comment={'user': {'id': 1, 'type': 'User'}}),
            'id as text': event(comment={'user': {'id': '214414801', 'type': 'User'}}),
            'bot': event(comment={'user': {'id': 214414801, 'type': 'Bot'}}),
            'issue not PR': event(issue={'number': 9, 'pull_request': None}),
            'other repo': event(repository={'full_name': 'someone/fork'}),
            'extra text': event(comment={'body': PHRASE + ' please'}),
            'two phrases': event(comment={'body': PHRASE + '\n' + PHRASE}),
            'wrong digest': event(comment={'body': PHRASE[:-1]}),
            'other repo task': event(comment={'body': 'Approve task other-thing 0123456789ab'}),
            'no body': event(comment={'body': None}),
        }
        for name, value in cases.items():
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    loop.approval_from_event(value)

    def test_only_open_drafts_branches_of_this_repository(self):
        good = {'state': 'open', 'head': {'ref': 'factory-drafts/123', 'repo': {'full_name': 'timbrydges/timscodefactory'}}}
        self.assertEqual(loop.check_branch(good), 'factory-drafts/123')
        for pull in ({**good, 'state': 'closed'},
                     {**good, 'head': {'ref': 'claude/x', 'repo': {'full_name': 'timbrydges/timscodefactory'}}},
                     {**good, 'head': {'ref': 'factory-drafts/123', 'repo': {'full_name': 'evil/fork'}}},
                     {**good, 'head': {'ref': 'factory-drafts/1;rm', 'repo': {'full_name': 'timbrydges/timscodefactory'}}}):
            with self.subTest(pull=pull), self.assertRaises(ValueError):
                loop.check_branch(pull)

    def test_approval_uses_the_intake_contract_check(self):
        calls = []
        def approve(task, phrase):
            calls.append((task, phrase))
            return {'status': 'APPROVED', 'task': '/runner/factory/projects/x/task.json'}
        self.assertEqual(loop.approve_comment(event(), approve=approve),
                         {'task': 'bonus-library-bridge-claim-page', 'status': 'APPROVED'})
        self.assertEqual(calls, [('bonus-library-bridge-claim-page', PHRASE)])

    def test_workflows_keep_their_controls(self):
        approval = (ROOT / '.github' / 'workflows' / 'factory-owner-approval.yml').read_text()
        for fragment in ('types: [created]', 'github.event.comment.user.id == 214414801', 'ref: main',
                         "grep -v -E '^(factory/intake/|factory/projects/|MANIFEST\\.sha256$)'",
                         'approve-comment --event "$GITHUB_EVENT_PATH"', 'check-branch'):
            self.assertIn(fragment, approval)
        for forbidden in ('pull_request_target', '--force', '/merge', 'gh pr merge'):
            self.assertNotIn(forbidden, approval)
        # The only secret is the owner's narrow merge token, in the plan-merge step alone.
        recording, merging = approval.split('Merge the plan', 1)
        self.assertNotIn('secrets.', recording)
        self.assertEqual(approval.count('secrets.'), 1)
        self.assertIn('${{ secrets.FACTORY_APPROVAL_MERGE_TOKEN }}', merging)
        self.assertIn('scripts/approval_merge.py', merging)
        runner = (ROOT / '.github' / 'workflows' / 'factory-cloud-runner.yml').read_text()
        self.assertIn('A drafts pull request is already open; not drafting.', runner)
        self.assertIn('github_owner_loop.py draft', runner)
        self.assertIn('git push --quiet origin --delete "$B"', runner)
        self.assertIn('Allow GitHub Actions to create and approve pull requests', runner)


if __name__ == '__main__':
    unittest.main()
