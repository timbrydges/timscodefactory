"""Runner drill against a local bare remote: contention, crash and restart all pass. No network."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('runner_drill', ROOT / 'scripts' / 'runner_drill.py')
drill = importlib.util.module_from_spec(spec); spec.loader.exec_module(drill)


class RunnerDrillTests(unittest.TestCase):
    def test_every_check_passes_and_only_the_drill_branch_is_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            remote = Path(tmp) / 'remote.git'
            subprocess.run(['git', 'init', '-q', '--bare', str(remote)], check=True)
            report = drill.drill(str(remote), 'factory-drill/test', Path(tmp) / 'work')
            self.assertTrue(report['passed'], json.dumps(report['checks'], indent=1))
            self.assertEqual(len(report['checks']), 10)
            branches = subprocess.run(['git', '-C', str(remote), 'branch', '--format=%(refname:short)'],
                                      capture_output=True, text=True, check=True).stdout.split()
            self.assertEqual(branches, ['factory-drill/test'])

    def test_identical_state_from_two_workers_never_both_push(self):
        # Regression: same content, parent and second used to give the same commit SHA,
        # so the second push was a no-op success and both workers ran the batch.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            remote = base / 'remote.git'
            subprocess.run(['git', 'init', '-q', '--bare', str(remote)], check=True)
            seed = base / 'seed'
            drill.git('init', '-q', '-b', 'factory-drill/x', str(seed))
            (seed / 'unattended-ledger.json').write_text('{}')
            drill.git('add', '.', cwd=seed); drill.git('commit', '-qm', 's', cwd=seed)
            drill.git('push', '-q', str(remote), 'HEAD:refs/heads/factory-drill/x', cwd=seed)
            states = []
            for name in ('a', 'b'):
                state, root = base / name / 'state', base / name / 'root'
                drill.git('clone', '-q', '--branch', 'factory-drill/x', str(remote), str(state))
                root.mkdir(parents=True)
                (root / 'unattended-ledger.json').write_text('{"2026-12-27": "3.00"}')
                states.append(drill.cloud_runner.StateBranch(state, root, branch='factory-drill/x'))
            states[0].persist()
            with self.assertRaises(subprocess.CalledProcessError):
                states[1].persist()

    def test_refuses_any_branch_but_a_drill_branch(self):
        for branch in ('factory-runner-state', 'main'):
            with self.subTest(branch=branch), self.assertRaises(SystemExit):
                drill.main(['--remote', 'x', '--branch', branch, '--work', 'y'])

    def test_workflow_is_manual_secret_free_and_cleans_up(self):
        text = (ROOT / '.github' / 'workflows' / 'factory-runner-drill.yml').read_text()
        self.assertIn('workflow_dispatch:', text)
        for forbidden in ('secrets.', 'environment:', 'schedule:', 'push:', '--force', 'factory-runner-state'):
            self.assertNotIn(forbidden, text)
        self.assertIn('--delete "factory-drill/$GITHUB_RUN_ID"', text)


if __name__ == '__main__':
    unittest.main()
