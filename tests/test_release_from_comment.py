"""Release from phone: comment parsing, owner gate, plan reply, release via the audited script,
workflow and AWS role shape. No network."""
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('release_from_comment', ROOT / 'scripts' / 'release_from_comment.py')
rfc = importlib.util.module_from_spec(spec); spec.loader.exec_module(rfc)
rel = rfc.rel
MIGRATION = '20261204000000_claim_link_rotation.sql'


def git(cwd, *args):
    return subprocess.run(['git', '-C', str(cwd), '-c', 'user.name=T', '-c', 'user.email=t@example.invalid',
                           '-c', 'commit.gpgsign=false', *args], check=True, capture_output=True, text=True).stdout


class FakeDB:
    def __init__(self, app_commit):
        self.item = {'PK': rel.BUDGET_KEY['PK'], 'SK': rel.BUDGET_KEY['SK'], 'app_commit': {'S': app_commit}}
        self.updates = []

    def get_item(self, **kwargs):
        return {'Item': self.item}

    def update_item(self, **kwargs):
        self.updates.append(kwargs)
        self.item['app_commit'] = kwargs['ExpressionAttributeValues'][':c']


class FakeVercel:
    def __init__(self):
        self.deploys = []

    def ready_production(self, sha):
        return []

    def upsert_activation(self, sha):
        return {'created': True}

    def deploy(self, sha):
        self.deploys.append(sha)
        return {'id': 'dpl_1', 'url': 'bonus.example'}


def event(body, user_id=rfc.OWNER_ID):
    return {'comment': {'body': body, 'user': {'id': user_id}}}


class ParseTests(unittest.TestCase):
    def test_exact_shapes_only(self):
        sha = 'a' * 40
        self.assertEqual(rfc.parse('Release plan'), ('plan',))
        self.assertEqual(rfc.parse(f'Release {sha} to production'), ('release', f'Release {sha} to production', []))
        self.assertEqual(rfc.parse(f'Release {sha} to production\nMigrations applied: a.sql b.sql'),
                         ('release', f'Release {sha} to production', ['a.sql', 'b.sql']))
        for body in ['Release it', 'Release plan please', f'Release {sha[:12]} to production',
                     f'Please Release {sha} to production', f'Release {sha} to production\nalso deploy',
                     f'Release {sha} to production\nMigrations applied: a.sql; rm -rf /',
                     f'Release {sha} to production\nMigrations applied: a.sql\nmore', '']:
            with self.subTest(body=body):
                self.assertIsNone(rfc.parse(body))


class HandleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        seed = base / 'seed'; seed.mkdir()
        git(seed, 'init', '-q', '-b', 'main')
        (seed / 'a.txt').write_text('a'); git(seed, 'add', '.'); git(seed, 'commit', '-qm', 'base')
        self.previous = git(seed, 'rev-parse', 'HEAD').strip()
        (seed / 'supabase/migrations').mkdir(parents=True)
        (seed / 'supabase/migrations' / MIGRATION).write_text('create function x();')
        git(seed, 'add', '.')
        git(seed, 'commit', '-qm', 'Rotate claim links\n\nFactory attempt claim-rotation-schema-001; reviewer verdict APPROVE.')
        self.sha = git(seed, 'rev-parse', 'HEAD').strip()
        origin = base / 'origin.git'
        subprocess.run(['git', 'clone', '-q', '--bare', str(seed), str(origin)], check=True)
        self.repo = base / 'clone'
        subprocess.run(['git', 'clone', '-q', str(origin), str(self.repo)], check=True)
        self.audit = base / 'audit'
        self.db, self.vercel = FakeDB(self.previous), FakeVercel()

    def handle(self, body, **kwargs):
        return rfc.handle(event(body, **kwargs), repo=self.repo, audit_dir=self.audit, db=self.db, vercel=self.vercel)

    def test_non_owner_and_other_comments_do_nothing(self):
        self.assertEqual(self.handle('Release plan', user_id=1), (2, None))
        self.assertEqual(self.handle('Looks good'), (2, None))
        self.assertFalse(self.audit.exists())

    def test_plan_is_read_only_and_gives_the_exact_release_text(self):
        code, reply = self.handle('Release plan')
        self.assertEqual(code, 0)
        self.assertIn(f'Release {self.sha} to production\nMigrations applied: {MIGRATION}', reply)
        self.assertIn('all APPROVE', reply)
        self.assertEqual((self.db.updates, self.vercel.deploys), ([], []))
        self.assertFalse(self.audit.exists())

    def test_plan_when_already_released(self):
        self.db.item['app_commit'] = {'S': self.sha}
        code, reply = self.handle('Release plan')
        self.assertEqual(code, 0)
        self.assertIn('already the production release', reply)

    def test_release_from_the_planned_text(self):
        text = rfc.release_text(self.sha, [f'supabase/migrations/{MIGRATION}'])
        code, reply = self.handle(text)
        self.assertEqual(code, 0)
        self.assertIn('**Released**', reply)
        self.assertEqual(self.vercel.deploys, [self.sha])
        [audit] = [json.loads(p.read_text()) for p in self.audit.glob('release-*.json')]
        self.assertEqual(audit['status'], 'RELEASED')
        self.assertTrue(audit['approval_phrase_matched'])

    def test_missing_migration_confirmation_stops_with_the_gate_message(self):
        code, reply = self.handle(f'Release {self.sha} to production')
        self.assertEqual(code, 1)
        self.assertIn('apply and confirm these migrations first', reply)
        self.assertEqual((self.db.updates, self.vercel.deploys), ([], []))
        self.assertEqual(len(list(self.audit.glob('release-*.json'))), 1)

    def test_stale_sha_stops(self):
        code, reply = self.handle(rfc.release_text(self.previous, []))
        self.assertEqual(code, 1)
        self.assertIn('tip of bonus-library main', reply)
        self.assertEqual(self.vercel.deploys, [])

    def test_only_gate_errors_are_echoed(self):
        reply = rfc.release_reply({'sha': 'a' * 40, 'status': 'STOPPED',
                                   'error': 'ClientError: arn:aws:iam::1:role/x is not authorized'})
        self.assertNotIn('arn:aws', reply)
        self.assertIn('see the run log', reply)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / '.github/workflows/bonus-library-release.yml').read_text()
        self.flow = yaml.safe_load(self.text)

    def test_owner_only_main_only_serialised(self):
        job = self.flow['jobs']['release']
        self.assertIn('github.event.comment.user.id == 214414801', job['if'])
        self.assertEqual(job['environment'], 'bonus-library-release')
        self.assertEqual(self.flow['concurrency'], {'group': 'bonus-library-release', 'cancel-in-progress': False})
        self.assertIn('test "$GITHUB_REF" = "refs/heads/main"', self.text)
        self.assertEqual(self.flow['permissions'], {'contents': 'read'})

    def test_comment_text_never_reaches_a_shell_and_audit_is_never_forced(self):
        self.assertNotIn('comment.body }}', self.text)
        self.assertNotIn('--force', self.text)
        self.assertNotIn('push -f', self.text)
        self.assertIn('HEAD:refs/heads/factory-release-audit', self.text)

    def test_no_long_lived_aws_keys(self):
        self.assertIn('role-to-assume: ${{ vars.BONUS_LIBRARY_RELEASE_ROLE_ARN }}', self.text)
        self.assertNotIn('AWS_SECRET_ACCESS_KEY', self.text)


class RoleTests(unittest.TestCase):
    def test_role_is_bound_to_this_workflow_and_the_budget_record(self):
        template = json.loads((ROOT / 'infra/roles/bonus-library-release.cloudformation.json').read_text())
        role = template['Resources']['ReleaseRole']['Properties']
        [trust] = role['AssumeRolePolicyDocument']['Statement']
        cond = trust['Condition']['StringEquals']
        prefix = 'token.actions.githubusercontent.com:'
        self.assertEqual(cond[prefix + 'workflow'], 'bonus-library-release')
        self.assertEqual(cond[prefix + 'environment'], 'bonus-library-release')
        self.assertEqual(cond[prefix + 'ref'], 'refs/heads/main')
        self.assertEqual(cond[prefix + 'actor_id'], '214414801')
        self.assertTrue(cond[prefix + 'sub'].endswith(':environment:bonus-library-release'))
        [policy] = role['Policies']
        [statement] = policy['PolicyDocument']['Statement']
        self.assertEqual(statement['Action'], ['dynamodb:GetItem', 'dynamodb:UpdateItem'])
        self.assertTrue(statement['Resource'].endswith(':table/' + rel.TABLE))
        self.assertEqual(statement['Condition']['ForAllValues:StringEquals']['dynamodb:LeadingKeys'],
                         [rel.BUDGET_KEY['PK']['S']])


if __name__ == '__main__':
    unittest.main()
