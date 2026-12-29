"""One owner comment registers a project, with no guessed ids or commands. No network."""
import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('onboard_project', ROOT / 'scripts' / 'onboard_project.py')
onboard = importlib.util.module_from_spec(spec); spec.loader.exec_module(onboard)


class FakeGitHub:
    def __init__(self, repos=None, files=None):
        self.repos = repos if repos is not None else {
            'timbrydges/shop-site': {'id': 42, 'full_name': 'timbrydges/shop-site', 'private': True}}
        self.files = files if files is not None else {
            ('timbrydges/shop-site', 'package.json'): json.dumps({'dependencies': {'next': '16.0.0'}}).encode(),
            ('timbrydges/shop-site', 'package-lock.json'): b'{}'}

    def get(self, path):
        if path.endswith('/contents/.github/workflows'):
            return getattr(self, 'workflows', None)
        return self.repos.get(path.removeprefix('/repos/'))

    def file(self, repo, path):
        return self.files.get((repo, path))


def event(body, user_id=214414801):
    return {'comment': {'body': body, 'user': {'id': user_id}}}


class OnboardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.registry = Path(tmp.name) / 'projects'
        shutil.copytree(ROOT / 'factory' / 'runner' / 'projects', self.registry)
        self.before = sorted(p.name for p in self.registry.iterdir())

    def run_it(self, body, github=None, **kwargs):
        return onboard.onboard(event(body, **kwargs), registry=self.registry, github=github or FakeGitHub())

    def test_a_nextjs_repository_is_registered_with_looked_up_ids(self):
        result = self.run_it('Add project timbrydges/shop-site')
        self.assertEqual(result['status'], 'REGISTERED')
        record = json.loads((self.registry / 'shop-site.json').read_text())
        self.assertEqual(record, {'kind': 'factory_project_v1', 'name': 'shop-site',
                                  'repository': 'timbrydges/shop-site', 'repository_id': 42,
                                  'installation_id': 173585570, 'check_profile': 'nextjs-typescript'})
        text = onboard.reply(result, 'https://github.com/x/pull/1')
        self.assertIn('Repository access > add `timbrydges/shop-site`', text)
        self.assertFalse(result['has_ci'])
        self.assertIn('no GitHub Actions workflow', text)
        self.assertNotIn('no GitHub Actions workflow', onboard.reply({**result, 'has_ci': True}))
        self.assertIn('`Plan for shop-site: <goal>`', text)

    def test_profiles_come_only_from_package_json(self):
        repo = 'timbrydges/shop-site'
        node = FakeGitHub(files={(repo, 'package.json'): b'{"scripts": {"test": "node --test"}}'})
        self.assertEqual(self.run_it('add project timbrydges/shop-site as shop', node)['record']['check_profile'], 'node-test')
        (self.registry / 'shop.json').unlink()
        for files, reason in (({}, 'no package.json'),
                              ({(repo, 'package.json'): b'{"dependencies": {"next": "1"}}'}, 'without package-lock.json'),
                              ({(repo, 'package.json'): b'{"scripts": {"build": "x"}}'}, 'no `test` script'),
                              ({(repo, 'package.json'): b'not json'}, 'not valid JSON')):
            result = self.run_it('Add project timbrydges/shop-site', FakeGitHub(files=files))
            self.assertEqual(result['status'], 'REFUSED')
            self.assertIn(reason, result['reason'])
        self.assertEqual(sorted(p.name for p in self.registry.iterdir()), self.before)

    def test_refusals_never_write_a_record(self):
        cases = {
            'Add project timbrydges/bonus-library': 'already registered',
            'Add project timbrydges/shop-site as factory-test-app': 'not a free project name',
            'Add project someone-else/shop-site': 'cannot read',
            'Add project timbrydges/shop-site\nrm -rf /': 'write exactly',
            'Add project timbrydges/shop-site as bonus': 'prefix',
        }
        github = FakeGitHub()
        github.repos['someone-else/shop-site'] = None
        for body, reason in cases.items():
            result = self.run_it(body, github)
            self.assertNotEqual(result['status'], 'REGISTERED', body)
            self.assertIn(reason, result.get('reason', ''), body)
        self.assertIn('Fine-grained tokens', onboard.reply({'status': 'NEEDS_ACCESS', 'repository': 'a/b', 'reason': ''}))
        other_owner = FakeGitHub(repos={'acme/site': {'id': 7, 'full_name': 'acme/site'}})
        self.assertIn('source app installation is unknown', self.run_it('Add project acme/site', other_owner)['reason'])
        self.assertEqual(self.run_it('Add project timbrydges/shop-site', user_id=1), {'status': 'IGNORED'})
        self.assertEqual(sorted(p.name for p in self.registry.iterdir()), self.before)

    def test_workflow_is_owner_only_and_adds_only_the_record(self):
        text = (ROOT / '.github' / 'workflows' / 'factory-project-onboarding.yml').read_text()
        self.assertIn('github.event.comment.user.id == 214414801', text)
        self.assertIn("startsWith(github.event.comment.body, 'Add project ')", text)
        self.assertIn('git add "factory/runner/projects/$name.json" MANIFEST.sha256', text)
        self.assertEqual(text.count('secrets.'), 1)


if __name__ == '__main__':
    unittest.main()
