"""The owner hears once when a whole plan has merged. No network."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('plan_notice', ROOT / 'scripts' / 'plan_notice.py')
notice = importlib.util.module_from_spec(spec); spec.loader.exec_module(notice)

PLAN = 'bonus-library-bridge-video-display-plan'


class FakeGitHub:
    def __init__(self, pulls=None, comments=None):
        self.pulls = pulls if pulls is not None else {PLAN: 687}
        self.existing = comments or []
        self.posted = []

    def plan_pull(self, plan):
        return self.pulls.get(plan)

    def comments(self, number):
        return self.existing + [{'body': b} for n, b in self.posted if n == number]

    def comment(self, number, text):
        self.posted.append((number, text))


def entry(**changes):
    value = {'plan': PLAN, 'repository': 'timbrydges/bonus-library', 'complete': True,
             'spent_usd': '0.31', 'migrations': ['supabase/migrations/20261229004725_bridge_youtube_video.sql'],
             'written': [], 'held': []}
    value.update(changes)
    return value


class PlanNoticeTests(unittest.TestCase):
    def test_a_complete_plan_is_announced_once_with_its_sql_and_release_step(self):
        github = FakeGitHub()
        self.assertEqual(notice.run({'plans': [entry()]}, github),
                         [{'plan': PLAN, 'status': 'NOTIFIED', 'pull_request': 687}])
        number, text = github.posted[0]
        self.assertEqual(number, 687)
        self.assertIn('every task of', text)
        self.assertIn('20261229004725_bridge_youtube_video.sql', text)
        self.assertIn('comment `Release plan`', text)
        self.assertIn('Nothing is live yet', text)
        self.assertEqual(notice.run({'plans': [entry()]}, github), [])  # Marker: never twice.
        self.assertEqual(len(github.posted), 1)

    def test_unfinished_unknown_or_unreleasable_plans(self):
        github = FakeGitHub(pulls={'factory-test-app-capitalize-words': 684})
        self.assertEqual(notice.run({'plans': [entry(complete=False), entry(plan='../x'),
                                               entry(plan='no-such-plan')]}, github),
                         [{'plan': 'no-such-plan', 'status': 'NO_PLAN_PULL_REQUEST'}])
        notice.run({'plans': [entry(plan='factory-test-app-capitalize-words',
                                    repository='timbrydges/factory-test-app', migrations=[])]}, github)
        text = github.posted[0][1]
        self.assertIn('`Release plan for factory-test-app`', text)
        self.assertNotIn('Supabase', text)

    def test_an_unreadable_report_tells_nothing(self):
        self.assertEqual(notice.main(['--report', str(ROOT / 'no-such-report.json')]), 0)

    def test_workflow_reads_the_check_report_and_never_releases(self):
        text = (ROOT / '.github' / 'workflows' / 'factory-cloud-runner.yml').read_text()
        self.assertIn('| tee "$RUNNER_TEMP/plans.json"', text)
        step = text.split('Tell the owner once when a whole plan has merged')[1].split('- name:')[0]
        self.assertIn('scripts/plan_notice.py --report "$RUNNER_TEMP/plans.json"', step)
        self.assertIn('github.token', step)
        self.assertNotIn('secrets.', step)


if __name__ == '__main__':
    unittest.main()
