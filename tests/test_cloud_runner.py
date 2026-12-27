"""Cloud runner: owner switch, eligibility, delivered check, caps and durable state. No network."""
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('cloud_runner', ROOT / 'scripts' / 'cloud_runner.py')
cloud = importlib.util.module_from_spec(spec); spec.loader.exec_module(cloud)

NOW = datetime(2026, 12, 9, 12, tzinfo=timezone.utc)


def activation(**overrides):
    record = {'kind': 'factory_cloud_activation_v1', 'approved_by': 'tim_brydges',
              'expires_at': (NOW + timedelta(days=30)).isoformat(), 'approved_since': '2026-12-09T00:00:00+00:00',
              'max_usd_per_day': '6.00', 'max_usd_per_month': '30.00', 'max_attempts_per_run': 3,
              'publish_approved': True, 'input_price': '1.00', 'output_price': '5.00',
              'reviewer_input_price': '4.00', 'reviewer_output_price': '20.00',
              'qa_input_price': '1.50', 'qa_output_price': '7.50'}
    record.update(overrides)
    return record


class Git:
    """Fake git: ls-remote heads, intake commit times, and state-branch commands."""
    def __init__(self, heads=(), times=None, push_fails=False):
        self.heads, self.times, self.push_fails, self.calls = heads, times or {}, push_fails, []

    def __call__(self, args, **kw):
        self.calls.append(args)
        out, code = '', 0
        if 'ls-remote' in args:
            out = ''.join(f'abc\t{h}\n' for h in self.heads)
        elif 'log' in args:
            task = args[-1].split('/')[2]
            out = self.times.get(task, '')
        elif 'diff' in args:
            code = 1
        elif 'push' in args and self.push_fails:
            raise subprocess.CalledProcessError(1, args)
        return subprocess.CompletedProcess(args, code, out, '')


class CloudRunnerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.root, self.state, self.bonus = base / 'root', base / 'state', base / 'bonus'
        for folder in (self.state, self.bonus):
            folder.mkdir()
        self.record = base / 'cloud-activation.json'
        patcher = mock.patch.object(cloud, 'ACTIVATION', self.record)
        patcher.start(); self.addCleanup(patcher.stop)
        self.ran = []

    def write(self, record):
        self.record.write_text(json.dumps(record))

    def run_once(self, root, *, env, now, persist, in_flight=None):
        self.ran.append(json.loads((Path(root) / cloud.unattended.ACTIVATION).read_text()))
        cloud.unattended.record_spend(root, now, '0.01')
        persist()
        return {'status': 'RAN', 'results': []}

    def go(self, git, approved=('bonus-library-new-task',)):
        return cloud.run(self.root, self.state, self.bonus, now=NOW, env={}, git=git,
                         approved=list(approved), run_once=self.run_once)

    def test_without_the_owner_record_nothing_runs(self):
        self.assertEqual(self.go(Git())['status'], 'DISABLED')
        self.assertEqual(self.ran, [])

    def test_invalid_records_refuse(self):
        for record in (activation(approved_by='someone'), activation(kind='factory_unattended_activation_v1'),
                       activation(max_usd_per_month='500'), activation(max_usd_per_day='40', max_usd_per_month='30'),
                       activation(expires_at=(NOW + timedelta(days=60)).isoformat()),
                       activation(approved_since='2026-12-09'), dict(activation(), merge=True),
                       activation(max_attempts_per_run=9)):
            with self.subTest(record=record):
                self.write(record)
                with self.assertRaises((ValueError, KeyError)):
                    self.go(Git())
        self.assertEqual(self.ran, [])

    def test_only_new_undelivered_approvals_run_within_caps(self):
        self.write(activation())
        times = {'bonus-library-old': '2026-11-20T10:00:00+00:00', 'bonus-library-merged': '2026-12-09T08:00:00+00:00',
                 'bonus-library-published': '2026-12-09T08:00:00+00:00',
                 'bonus-library-new-task': '2026-12-09T09:00:00+00:00'}
        acceptance = self.bonus / 'tests' / 'factory-acceptance' / 'merged.acceptance.test.mjs'
        acceptance.parent.mkdir(parents=True); acceptance.write_text('')
        git = Git(heads=['refs/heads/factory/published-001', 'refs/heads/factory/new-task-v2-001'], times=times)
        result = self.go(git, approved=[*times, 'bonus-library-unknown'])
        self.assertEqual(result['status'], 'RAN')
        [record] = self.ran
        self.assertEqual(record['tasks'], ['bonus-library-new-task'])
        self.assertEqual(record['kind'], 'factory_unattended_activation_v1')
        self.assertEqual(record['key_source'], 'environment')
        self.assertNotIn('approved_since', record)
        cloud.unattended_record_valid(record, NOW)  # The generated record passes the shared reader.

    def test_monthly_cap_limits_today_and_stops_when_spent(self):
        self.write(activation())
        (self.state / cloud.unattended.LEDGER).write_text(json.dumps({'2026-12-01': '27.50', '2026-11-30': '9'}))
        self.go(Git(times={'bonus-library-new-task': '2026-12-09T09:00:00+00:00'}))
        self.assertEqual(self.ran[-1]['max_usd_per_day'], '2.50')
        (self.state / cloud.unattended.LEDGER).write_text(json.dumps({'2026-12-01': '30.00'}))
        self.assertEqual(self.go(Git())['status'], 'MONTH_BUDGET_REACHED')
        self.assertEqual(len(self.ran), 1)

    def test_nothing_eligible_spends_nothing(self):
        self.write(activation())
        self.assertEqual(self.go(Git(times={}))['status'], 'NOTHING_TO_RUN')
        self.assertEqual(self.ran, [])

    def test_state_branch_push_failure_propagates(self):
        self.write(activation())
        with self.assertRaises(subprocess.CalledProcessError):
            self.go(Git(times={'bonus-library-new-task': '2026-12-09T09:00:00+00:00'}, push_fails=True))

    def test_persist_commits_and_pushes_only_the_ledger_to_the_state_branch(self):
        self.root.mkdir()
        (self.root / cloud.unattended.LEDGER).write_text('{"2026-12-09": "3.75"}')
        git = Git()
        cloud.StateBranch(self.state, self.root, git).persist()
        self.assertEqual((self.state / cloud.unattended.LEDGER).read_text(), '{"2026-12-09": "3.75"}')
        push = git.calls[-1]
        self.assertIn('push', push)
        self.assertEqual(push[-1], 'HEAD:refs/heads/factory-runner-state')
        self.assertNotIn('--force', push)

    @unittest.skipUnless(cloud.shutil.which('openssl'), 'openssl required')
    def test_source_config_pins_the_secret_keys_fingerprint_and_passes_the_strict_reader(self):
        self.root.mkdir()
        key, parent = self.root.parent / 'keys' / 'app.pem', self.root / 'attempts'
        key.parent.mkdir(); parent.mkdir()
        subprocess.run(['openssl', 'genrsa', '-out', str(key), '2048'], check=True, capture_output=True)
        path = cloud.write_source_config(self.root, key, parent, env={'FACTORY_SOURCE_APP_CLIENT_ID': 'Iv23liABCDEF1234'})
        config = json.loads(path.read_text())
        self.assertEqual(config['installation_id'], cloud.DEFAULT_INSTALLATION_ID)
        self.assertEqual(config['repository_id'], 1375052827)
        self.assertRegex(config['public_fingerprint'], r'^SHA256:[A-Za-z0-9+/]{43}=$')
        with self.assertRaises(Exception):
            cloud.write_source_config(self.root, key, parent, env={'FACTORY_SOURCE_APP_CLIENT_ID': 'bad id!'})

    def test_uncertain_outcomes_block_the_task_until_the_owner_reconciles(self):
        times = {'bonus-library-new-task': '2026-12-09T09:00:00+00:00'}
        (self.state / 'results').mkdir()
        (self.state / 'results' / 'new-task-001.json').write_text(
            json.dumps({'outcome': {'status': 'NEEDS_RECONCILIATION'}}))
        self.write(activation())
        result = self.go(Git(times=times))
        self.assertEqual(result, {'status': 'NOTHING_TO_RUN', 'model_calls': 0,
                                  'needs_owner_review': ['new-task-001']})
        self.assertFalse(cloud.succeeded(result))
        self.assertEqual(self.ran, [])
        # Ids already used are reserved, so the next attempt is never 001 again.
        self.assertTrue((self.root / 'dev-inputs' / 'new-task-001').is_dir())
        self.write(activation(reconciled=['new-task-001']))
        self.assertEqual(self.go(Git(times=times))['status'], 'RAN')
        self.assertNotIn('reconciled', self.ran[-1])
        for bad in (['../x'], 'new-task-001', [7]):
            self.write(activation(reconciled=bad))
            with self.assertRaises(ValueError):
                self.go(Git(times=times))

    def test_definite_outcomes_do_not_block_and_published_ids_are_reserved(self):
        (self.state / 'results').mkdir()
        (self.state / 'results' / 'new-task-001.json').write_text(json.dumps({'outcome': {'status': 'REJECTED'}}))
        self.write(activation())
        git = Git(heads=['refs/heads/factory/other-004'], times={'bonus-library-new-task': '2026-12-09T09:00:00+00:00'})
        self.assertEqual(self.go(git)['status'], 'RAN')
        self.assertTrue((self.root / 'dev-inputs' / 'other-004').is_dir())

    def test_persist_keeps_attempt_summaries_on_the_state_branch(self):
        (self.root / 'dev-results').mkdir(parents=True)
        (self.root / cloud.unattended.LEDGER).write_text('{}')
        (self.root / 'dev-results' / 'new-task-002.json').write_text('{"outcome": {"status": "STOPPED"}}')
        (self.root / 'dev-results' / 'factory-report.html').write_text('<html>')
        git = Git()
        cloud.StateBranch(self.state, self.root, git).persist()
        self.assertTrue((self.state / 'results' / 'new-task-002.json').is_file())
        self.assertFalse((self.state / 'results' / 'factory-report.html').exists())
        self.assertIn('results', next(c for c in git.calls if 'add' in c))

    def test_plan_reports_eligible_tasks_without_running_or_spending(self):
        self.write(activation())
        result = cloud.run(self.root, self.state, self.bonus, now=NOW, env={}, approved=['bonus-library-new-task'],
                           git=Git(times={'bonus-library-new-task': '2026-12-09T09:00:00+00:00'}),
                           run_once=self.run_once, dry=True)
        self.assertEqual(result, {'status': 'READY', 'tasks': ['bonus-library-new-task'], 'model_calls': 0})
        self.assertEqual(self.ran, [])
        self.assertFalse((self.root / cloud.unattended.ACTIVATION).exists())

    def test_retired_tasks_never_run_even_when_their_attempts_are_reconciled(self):
        self.write(activation(reconciled=['old-task-001'], retired=['bonus-library-old-task']))
        (self.state / 'results').mkdir()
        (self.state / 'results' / 'old-task-001.json').write_text(json.dumps({'outcome': {'status': 'NEEDS_RECONCILIATION'}}))
        times = {'bonus-library-old-task': '2026-12-09T09:00:00+00:00'}
        result = self.go(Git(times=times), approved=['bonus-library-old-task'])
        self.assertEqual(result, {'status': 'NOTHING_TO_RUN', 'model_calls': 0})
        self.assertEqual(self.ran, [])
        self.write(activation(reconciled=['old-task-001']))  # Reconciled alone lets it run again.
        self.assertEqual(self.go(Git(times=times), approved=['bonus-library-old-task'])['status'], 'RAN')
        for bad in ('old-task', ['../x'], [1]):
            with self.subTest(bad=bad):
                self.write(activation(retired=bad))
                with self.assertRaises(ValueError):
                    self.go(Git())

    def test_an_in_flight_marker_blocks_the_task_until_reconciled(self):
        self.write(activation())
        (self.state / cloud.INFLIGHT).mkdir()
        (self.state / cloud.INFLIGHT / 'bonus-library-new-task.json').write_text(
            json.dumps({'task': 'bonus-library-new-task', 'first_attempt': 'new-task-001'}))
        times = {'bonus-library-new-task': '2026-12-09T09:00:00+00:00'}
        result = self.go(Git(times=times))
        self.assertEqual(result, {'status': 'NOTHING_TO_RUN', 'model_calls': 0, 'needs_owner_review': ['new-task-001']})
        self.assertFalse(cloud.succeeded(result))  # The job fails so GitHub notifies the owner.
        (self.state / cloud.INFLIGHT / 'bonus-library-new-task.json').write_text('garbled')
        self.assertEqual(self.go(Git(times=times))['needs_owner_review'], ['?'])  # Unreadable still blocks.
        self.write(activation(reconciled=['new-task-001']))
        (self.state / cloud.INFLIGHT / 'bonus-library-new-task.json').write_text(
            json.dumps({'task': 'bonus-library-new-task', 'first_attempt': 'new-task-001'}))
        self.assertEqual(self.go(Git(times=times))['status'], 'RAN')
        self.assertEqual(len(self.ran), 1)

    def test_the_marker_is_written_before_the_reservation_persist_and_cleared_after(self):
        events = []
        def invoke(args, env):
            events.append('batch')
            return {'status': 'APPROVED', 'spent_usd': '0.01'}
        def in_flight(task, active):
            events.append(('mark', task, active))
        self.write(activation())
        record = cloud.unattended_record(activation(), [t for t in cloud.unattended.approved_tasks() if t.startswith('bonus-library-')][-1:], '6.00')
        self.root.mkdir(); (self.root / cloud.unattended.ACTIVATION).write_text(json.dumps(record))
        cloud.unattended.run_once(self.root, env={'FACTORY_OPENAI_API_KEY': 'x', 'FACTORY_ANTHROPIC_API_KEY': 'x',
                                                  'FACTORY_GOOGLE_API_KEY': 'x'}, now=NOW, invoke=invoke,
                                  persist=lambda: events.append('persist'), in_flight=in_flight)
        task = [t for t in cloud.unattended.approved_tasks() if t.startswith('bonus-library-')][-1]
        self.assertEqual(events, [('mark', task, True), 'persist', 'batch', ('mark', task, False), 'persist'])

    def test_owner_pause_stops_before_any_check_or_spend(self):
        self.write(activation())
        control = self.state.parent / 'control.json'
        times = {'bonus-library-new-task': '2026-12-09T09:00:00+00:00'}
        for body, paused in (({'kind': 'factory_owner_control_v1', 'paused': True}, True),
                             ('not json', True), ({'paused': False}, True),
                             ({'kind': 'factory_owner_control_v1', 'paused': False}, False)):
            with self.subTest(body=body):
                control.write_text(body if isinstance(body, str) else json.dumps(body))
                git, self.ran = Git(times=times), []
                result = cloud.run(self.root, self.state, self.bonus, now=NOW, env={}, git=git,
                                   approved=['bonus-library-new-task'], run_once=self.run_once, control=control)
                self.assertEqual(result['status'] == 'PAUSED', paused)
                self.assertEqual(bool(self.ran), not paused)
                if paused:
                    self.assertEqual(git.calls, [])
                    self.assertTrue(cloud.succeeded(result))
        control.unlink()  # No control branch: running.
        self.assertEqual(self.go(Git(times=times))['status'], 'RAN')

    def test_exit_status_flags_stopped_runs_for_owner_notification(self):
        self.assertTrue(cloud.succeeded({'status': 'NOTHING_TO_RUN'}))
        self.assertTrue(cloud.succeeded({'status': 'RAN', 'results': [{'status': 'APPROVED_AND_PUBLISHED'}]}))
        self.assertFalse(cloud.succeeded({'status': 'RAN', 'results': [{'status': 'STOPPED'}]}))
        self.assertFalse(cloud.succeeded({'status': 'ALREADY_RUNNING'}))

    def test_the_workflow_keeps_its_safety_controls(self):
        text = (ROOT / '.github' / 'workflows' / 'factory-cloud-runner.yml').read_text()
        for fragment in ('group: factory-cloud-runner', 'cancel-in-progress: false', 'environment: factory-cloud',
                         "if: steps.plan.outputs.eligible == 'true'", 'scripts/cloud_runner.py plan',
                         "github.ref == 'refs/heads/main'", 'size=256m', 'umask 077', 'scripts/cloud_runner.py run',
                         'factory-owner-controls', '--control "$RUNNER_TEMP/control.json"'):
            self.assertIn(fragment, text)
        self.assertNotIn('pull_request', text)
        self.assertNotIn('--force', text)


if __name__ == '__main__':
    unittest.main()
