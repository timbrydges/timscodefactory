"""Feature pipeline: drafts each task only when its dependencies have merged on main."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('feature_pipeline', ROOT / 'scripts' / 'feature_pipeline.py')
pipeline = importlib.util.module_from_spec(spec); spec.loader.exec_module(pipeline)
import test_task_plan as plans  # noqa: E402


def git(cwd, *args):
    return subprocess.run(['git', '-C', str(cwd), '-c', 'user.name=T', '-c', 'user.email=t@example.invalid',
                           '-c', 'commit.gpgsign=false', *args], check=True, capture_output=True, text=True).stdout


class FeaturePipelineTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.seed = base / 'seed'; self.seed.mkdir()
        git(self.seed, 'init', '-q', '-b', 'main')
        (self.seed / 'src/app/dashboard').mkdir(parents=True)
        (self.seed / 'src/app/dashboard/library-browser.tsx').write_text('export const x = 1;\n')
        git(self.seed, 'add', '.'); git(self.seed, 'commit', '-qm', 'base')
        origin = base / 'origin.git'
        subprocess.run(['git', 'clone', '-q', '--bare', str(self.seed), str(origin)], check=True)
        git(self.seed, 'remote', 'add', 'origin', str(origin))
        self.clone = base / 'clone'
        subprocess.run(['git', 'clone', '-q', str(origin), str(self.clone)], check=True)
        self.features, self.intake = base / 'features', base / 'intake'
        self.features.mkdir()
        badge = dict(copy.deepcopy(plans.BADGE), reference_paths=['src/app/dashboard/archive-control.tsx'])
        (self.seed / 'src/app/dashboard/archive-control.tsx').write_text('export const archive = 1;\n')
        git(self.seed, 'add', '.'); git(self.seed, 'commit', '-qm', 'reference'); git(self.seed, 'push', '-q', 'origin', 'main')
        (self.features / 'reading-time.json').write_text(json.dumps(
            plans.feature(badge, plans.HELPER)))

    def advance(self):
        return pipeline.advance('reading-time', self.clone, features=self.features, intake=self.intake)

    def merge(self, idea_id):
        """Simulate the owner merging the Factory's PR for a task."""
        path = self.seed / pipeline.task_intake.acceptance_path(pipeline.task_id(idea_id))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('// merged\n')
        git(self.seed, 'add', '.'); git(self.seed, 'commit', '-qm', f'merge {idea_id}')
        git(self.seed, 'push', '-q', 'origin', 'main')
        return git(self.seed, 'rev-parse', 'HEAD').strip()

    def test_tasks_are_drafted_in_dependency_order_pinned_to_the_merged_main(self):
        first = self.advance()
        self.assertEqual([d['task'] for d in first['drafted']], ['bonus-library-reading-time-helper'])
        self.assertEqual(first['waiting_on_dependencies'], ['reading-time-badge'])
        record = json.loads((self.intake / 'bonus-library-reading-time-helper.json').read_text())
        self.assertEqual(record['status'], 'PENDING_APPROVAL')
        self.assertEqual(record['task']['target_commit'], first['main_commit'])
        # Running again before the merge drafts nothing new and never overwrites.
        again = self.advance()
        self.assertEqual(again['drafted'], [])
        self.assertEqual(again['already_drafted'], [{'task': 'bonus-library-reading-time-helper',
                                                     'status': 'PENDING_APPROVAL'}])
        merged_commit = self.merge('reading-time-helper')
        second = self.advance()
        self.assertEqual(second['merged'], ['reading-time-helper'])
        self.assertEqual([d['task'] for d in second['drafted']], ['bonus-library-reading-time-badge'])
        badge = json.loads((self.intake / 'bonus-library-reading-time-badge.json').read_text())['task']
        self.assertEqual(badge['target_commit'], merged_commit)
        self.assertNotEqual(badge['target_commit'], first['main_commit'])
        # The size of files the task may change is re-measured at the new pin.
        self.assertEqual(badge['source_file_bytes'], {'src/app/dashboard/library-browser.tsx': 20,
                                                      'src/app/dashboard/archive-control.tsx': 26})
        import hashlib
        self.assertEqual(badge['reference_paths'], ['src/app/dashboard/archive-control.tsx'])
        self.assertIn(hashlib.sha256(b'export const archive = 1;\n').hexdigest(),
                      badge['acceptance_tests'][0]['content'])
        self.assertTrue(second['drafted'][0]['approval_phrase'].startswith('Approve task bonus-library-reading-time-badge '))
        self.assertEqual(second['waiting_on_dependencies'], [])

    def test_input_class_uses_the_size_of_existing_files_on_main(self):
        # An existing 20 KB file the task changes exceeds the standard review request.
        (self.seed / 'src/app/dashboard/library-browser.tsx').write_text('x' * 20000)
        git(self.seed, 'add', '.'); git(self.seed, 'commit', '-qm', 'grow'); git(self.seed, 'push', '-q', 'origin', 'main')
        self.merge('reading-time-helper')
        self.advance()
        badge = json.loads((self.intake / 'bonus-library-reading-time-badge.json').read_text())['task']
        self.assertEqual(badge['source_file_bytes']['src/app/dashboard/library-browser.tsx'], 20000)
        self.assertEqual(badge['input_class'], 'large')


if __name__ == '__main__':
    unittest.main()
