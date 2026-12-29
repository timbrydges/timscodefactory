"""Owner-phrase releases for any registered Vercel project. No network."""
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / f'{name}.py')
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


rp = load('release_project')
rfc = load('release_from_comment')
NAME = 'factory-onboarding-test'


def git(folder, *args):
    return subprocess.run(['git', '-C', str(folder), *args], check=True, capture_output=True, text=True).stdout.strip()


def event(body, user_id=214414801):
    return {'comment': {'body': body, 'user': {'id': user_id}}}


class FakeVercel:
    def __init__(self, linked=1, ready=False):
        self.linked, self.ready, self.deployed = linked, ready, []

    def linked_project(self, repository_id):
        if self.linked != 1:
            raise ValueError(f'expected exactly one Vercel project linked to this repository, found {self.linked}')
        return {'id': 'prj_x', 'name': 'onboarding'}

    def ready_for(self, project_id, sha):
        return [{'uid': 'dpl_ready'}] if self.ready else []

    def deploy_project(self, project, record, sha):
        self.deployed.append((project['id'], record['repository'], sha))
        return {'id': 'dpl_new', 'url': 'onboarding.vercel.app'}


class ProjectReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.origin, self.repo, self.audit = base / 'origin', base / 'clone', base / 'audit'
        self.origin.mkdir()
        git(self.origin, 'init', '-q', '-b', 'main')
        self.commit('README.md', 'x', 'start')
        subprocess.run(['git', 'clone', '-q', str(self.origin), str(self.repo)], check=True)

    def commit(self, path, text, message):
        target = self.origin / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        git(self.origin, 'add', '-A')
        git(self.origin, '-c', 'user.name=t', '-c', 'user.email=t@x', 'commit', '-q', '-m', message)
        return git(self.origin, 'rev-parse', 'HEAD')

    def run_comment(self, body, vercel=None, **kwargs):
        found = rp.facts(event(body, **kwargs), repo=self.repo, audit_dir=self.audit)
        self.minute = getattr(self, 'minute', 0) + 1  # Each audit record a minute later, as in life.
        return rp.act(json.loads(json.dumps(found)), audit_dir=self.audit, vercel=vercel or FakeVercel(),
                      now=datetime(2026, 12, 30, 0, self.minute, tzinfo=timezone.utc))

    def test_plan_then_exact_phrase_releases_the_tip_and_audits(self):
        tip = self.commit('src/a.mjs', 'a', 'Add a\n\nFactory attempt factory-onboarding-test-a-001; reviewer verdict APPROVE')
        code, reply = self.run_comment(f'release plan for {NAME}')
        self.assertEqual(code, 0)
        self.assertIn(f'Release {NAME} {tip} to production', reply)
        self.assertFalse(self.audit.exists())  # Read-only.
        vercel = FakeVercel()
        code, reply = self.run_comment(f'Release {NAME} {tip} to production', vercel)
        self.assertEqual(code, 0, reply)
        self.assertEqual(vercel.deployed, [('prj_x', 'timbrydges/factory-onboarding-test', tip)])
        self.assertIn('**Released**', reply)
        [record] = (self.audit / 'projects' / NAME).glob('release-*.json')
        entry = json.loads(record.read_text())
        self.assertEqual((entry['status'], entry['sha'], entry['previous_release']), ('RELEASED', tip, None))
        code, reply = self.run_comment(f'Release plan for {NAME}')
        self.assertIn('already the production release', reply)

    def test_every_gate_stops_before_any_deploy(self):
        old = git(self.origin, 'rev-parse', 'HEAD')
        code, reply = self.run_comment(f'Release {NAME} {old} to production', FakeVercel(linked=0))
        self.assertIn('exactly one Vercel project', reply)
        tip = self.commit('src/b.mjs', 'b', 'Add b\n\nFactory attempt factory-onboarding-test-b-001; reviewer verdict REJECT')
        cases = {f'Release {NAME} {old} to production': 'tip of',
                 f'Release {NAME} {tip} to production': 'lacks an APPROVE'}
        for body, reason in cases.items():
            vercel = FakeVercel()
            code, reply = self.run_comment(body, vercel)
            self.assertEqual(code, 1)
            self.assertIn(reason, reply)
            self.assertEqual(vercel.deployed, [])

    def test_rollback_only_to_an_earlier_audited_release(self):
        first = git(self.origin, 'rev-parse', 'HEAD')
        self.assertEqual(self.run_comment(f'Release {NAME} {first} to production')[0], 0)
        second = self.commit('src/d.mjs', 'd', 'Add d')
        self.assertEqual(self.run_comment(f'Release {NAME} {second} to production')[0], 0)
        code, reply = self.run_comment(f'Rollback plan for {NAME}')
        self.assertIn(f'Rollback {NAME} to {first} in production', reply)
        vercel = FakeVercel()
        code, reply = self.run_comment(f'Rollback {NAME} to {first} in production', vercel)
        self.assertEqual(code, 0, reply)
        self.assertIn('**Rolled back**', reply)
        never = self.commit('src/e.mjs', 'e', 'Add e')
        code, reply = self.run_comment(f'Rollback {NAME} to {never} in production')
        self.assertIn('earlier audited production release', reply)

    def test_migrations_must_be_named(self):
        first = git(self.origin, 'rev-parse', 'HEAD')
        self.run_comment(f'Release {NAME} {first} to production')
        tip = self.commit('supabase/migrations/20261230000000_x.sql', 'select 1;', 'Add x')
        code, reply = self.run_comment(f'Release plan for {NAME}')
        self.assertIn('Migrations applied: 20261230000000_x.sql', reply)
        code, reply = self.run_comment(f'Release {NAME} {tip} to production')
        self.assertIn('apply and confirm these migrations first', reply)
        code, reply = self.run_comment(f'Release {NAME} {tip} to production\nMigrations applied: 20261230000000_x.sql')
        self.assertEqual(code, 0, reply)

    def test_commands_are_owner_only_exact_and_never_for_bonus_library(self):
        tip = git(self.origin, 'rev-parse', 'HEAD')
        self.assertEqual(self.run_comment(f'Release plan for {NAME}', user_id=1), (2, None))
        self.assertEqual(self.run_comment(f'release {NAME} {tip} to production'), (2, None))  # Exact case.
        self.assertIn('uses `Release plan`', self.run_comment('Release plan for bonus-library')[1])
        self.assertIn('not a registered project', self.run_comment('Release plan for no-such-app')[1])
        # Bonus Library's workflow stays silent on another project's command.
        self.assertEqual(rfc.handle(event(f'Release plan for {NAME}'), repo=self.repo, audit_dir=self.audit),
                         (2, None))
        self.assertEqual(rfc.handle(event('Release plan pls'), repo=self.repo, audit_dir=self.audit),
                         (2, rfc.NOT_A_COMMAND))

    def test_workflow_splits_secrets_between_two_jobs(self):
        text = (ROOT / '.github' / 'workflows' / 'factory-project-release.yml').read_text()
        facts, release = text.split('\n  release:\n')
        self.assertIn('secrets.FACTORY_BONUS_LIBRARY_TOKEN', facts)
        self.assertNotIn('VERCEL', facts)
        self.assertIn('secrets.BONUS_LIBRARY_VERCEL_TOKEN', release)
        self.assertNotIn('FACTORY_BONUS_LIBRARY_TOKEN', release)
        self.assertIn("if: needs.facts.outputs.facts != ''", release)
        self.assertIn('|| code=$?', release)


if __name__ == '__main__':
    unittest.main()
