"""Owner controls by comment: command parsing, pause record, status report. No network."""
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('owner_controls', ROOT / 'scripts' / 'owner_controls.py')
oc = importlib.util.module_from_spec(spec); spec.loader.exec_module(oc)

NOW = datetime(2026, 12, 26, 12, tzinfo=timezone.utc)


def event(body, user_id=214414801, user_type='User', action='created', repo='timbrydges/timscodefactory'):
    return {'action': action, 'repository': {'full_name': repo},
            'comment': {'body': body, 'user': {'id': user_id, 'type': user_type},
                        'html_url': 'https://github.com/timbrydges/timscodefactory/issues/1#c'}}


class CommandTests(unittest.TestCase):
    def test_owner_commands_are_recognized(self):
        for body, command in (('Factory status', 'status'), ('Pause factory', 'pause'),
                              ('resume factory\n', 'resume'), ('  Factory   status ', 'status')):
            with self.subTest(body=body):
                self.assertEqual(oc.command_from_event(event(body)), command)

    def test_anything_else_is_refused(self):
        for e in (event('Pause factory', user_id=1), event('Pause factory', user_type='Bot'),
                  event('Pause factory', action='edited'), event('Pause factory', repo='someone/fork'),
                  event('Pause factory now'), event('Please Pause factory'), event(None),
                  event('Pause factory', user_id='214414801')):
            with self.subTest(e=e), self.assertRaises(ValueError):
                oc.command_from_event(e)


class ControlRecordTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def test_pause_and_resume_write_an_auditable_record(self):
        reply = oc.apply('pause', event('Pause factory'), self.dir, now=NOW)
        record = oc.read_control(self.dir / oc.CONTROL)
        self.assertTrue(record['paused'])
        self.assertEqual((record['by'], record['at']), ('tim_brydges', '2026-12-26T12:00:00+00:00'))
        self.assertIn('issues/1', record['comment_url'])
        self.assertIn('paused', reply)
        oc.apply('resume', event('Resume factory'), self.dir, now=NOW)
        self.assertFalse(oc.read_control(self.dir / oc.CONTROL)['paused'])
        with self.assertRaises(ValueError):
            oc.apply('status', event('Factory status'), self.dir)

    def test_missing_means_running_and_unreadable_means_paused(self):
        self.assertFalse(oc.read_control(None)['paused'])
        self.assertFalse(oc.read_control(self.dir / 'absent.json')['paused'])
        for text in ('{', '[]', '{"paused": false}', '{"kind": "factory_owner_control_v1", "paused": "no"}'):
            with self.subTest(text=text):
                (self.dir / 'c.json').write_text(text)
                self.assertTrue(oc.read_control(self.dir / 'c.json')['paused'])


class StatusReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.state = Path(tmp.name)
        (self.state / 'results').mkdir()
        def result(attempt, outer, inner, cost, code=None):
            body = {'outcome': {'status': outer, 'result': {'status': inner, **({'failure_code': code} if code else {})}},
                    'total_cost_usd': cost}
            (self.state / 'results' / (attempt + '.json')).write_text(json.dumps(body))
        result('done-task-001', 'TICK_COMPLETED', 'REVIEW_ACCEPTED', '0.05')
        result('stuck-task-001', 'NEEDS_RECONCILIATION', 'NEEDS_RECONCILIATION', '0.02', 'source_match_not_unique')
        self.activation = {'expires_at': (NOW + timedelta(days=3)).isoformat(),
                           'approved_since': '2026-12-09T00:00:00+00:00',
                           'max_usd_per_day': '6.00', 'max_usd_per_month': '30.00', 'reconciled': []}

    def report(self, control=None, activation='default'):
        approved = ['bonus-library-done-task', 'bonus-library-stuck-task', 'bonus-library-new-task',
                    'bonus-library-old-task']
        times = {'bonus-library-old-task': datetime(2026, 11, 1, tzinfo=timezone.utc)}
        return oc.status_report(activation=self.activation if activation == 'default' else activation,
                                ledger={'2026-12-26': '0.10', '2026-12-15': '0.20', '2026-11-30': '5'},
                                control=control or {'paused': False}, state_dir=self.state,
                                approved=approved, approved_at=lambda t: times.get(t, NOW - timedelta(hours=1)),
                                drafts=1, now=NOW)

    def test_report_shows_state_spend_queue_review_and_outcomes(self):
        text = self.report()
        self.assertIn('**RUNNING**', text)
        self.assertIn('today US$0.10 of 6.00; this month US$0.30 of 30.00', text)
        self.assertIn('(3 days): renew it soon', text)
        self.assertIn('Approved, not yet run: `bonus-library-new-task`.', text)
        self.assertNotIn('`bonus-library-old-task`', text)
        self.assertIn('Drafts waiting for your approval: 1.', text)
        self.assertIn('waiting for your review: `stuck-task-001`', text)
        self.assertIn('| `stuck-task-001` | NEEDS_RECONCILIATION | source_match_not_unique | 0.0200 |', text)
        self.assertIn('| `done-task-001` | REVIEW_ACCEPTED | - | 0.0500 |', text)

    def test_report_shows_pause_and_off(self):
        self.assertIn('**PAUSED** since 2026-12-26', self.report({'paused': True, 'at': '2026-12-26T11:00:00+00:00'}))
        self.assertIn('fail-closed', self.report(oc.read_control(self.state / 'results')))
        self.assertIn('**OFF**', self.report(activation=None))

    def test_retired_tasks_are_neither_queued_nor_listed_for_review(self):
        self.activation['retired'] = ['bonus-library-stuck-task', 'bonus-library-new-task']
        text = self.report()
        self.assertIn('waiting for your review: none', text)
        self.assertIn('Approved, not yet run: none.', text)
        self.assertIn('Retired tasks (never run): 2.', text)

    def test_auto_merge_switch_is_shown(self):
        self.assertIn('Auto-merge: off', self.report())
        self.activation['auto_merge'] = True
        self.assertIn('Auto-merge: on', self.report())

    def test_interrupted_batches_are_reported_until_reconciled(self):
        (self.state / 'inflight').mkdir()
        (self.state / 'inflight' / 'bonus-library-new-task.json').write_text(json.dumps(
            {'task': 'bonus-library-new-task', 'first_attempt': 'new-task-001', 'started_at': 'x'}))
        self.assertIn('**Interrupted runs**', self.report())
        self.assertIn('`bonus-library-new-task` (`new-task-001`)', self.report())
        self.activation['reconciled'] = ['new-task-001']
        self.assertNotIn('Interrupted runs', self.report())

    def test_reconciled_attempts_are_not_listed_for_review(self):
        self.activation['reconciled'] = ['stuck-task-001']
        self.assertIn('waiting for your review: none', self.report())


class WorkflowTests(unittest.TestCase):
    def test_workflow_is_owner_only_and_spends_nothing(self):
        text = (ROOT / '.github' / 'workflows' / 'factory-owner-controls.yml').read_text()
        for fragment in ('github.event.comment.user.id == 214414801', 'ref: main', 'cancel-in-progress: false',
                         'scripts/owner_controls.py command', 'refs/heads/factory-owner-controls'):
            self.assertIn(fragment, text)
        for forbidden in ('secrets.', 'environment:', '--force', 'pull_request_target', 'cloud_runner.py run'):
            self.assertNotIn(forbidden, text)


if __name__ == '__main__':
    unittest.main()
