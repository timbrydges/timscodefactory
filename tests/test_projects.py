"""Project registry: records, task naming and attempt ids across projects."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from factory_runtime import projects  # noqa: E402
from factory_runtime import task_intake  # noqa: E402


def record(name, repository, **changes):
    value = {'kind': 'factory_project_v1', 'name': name, 'repository': repository,
             'repository_id': 1, 'installation_id': 2, 'check_profile': 'node-test'}
    value.update(changes)
    return value


class RegistryTests(unittest.TestCase):
    def registry(self, *records):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        for item in records:
            (Path(tmp.name) / f"{item['name']}.json").write_text(json.dumps(item))
        return tmp.name

    def test_registered_projects(self):
        found = projects.all_projects()
        self.assertEqual(found['bonus-library']['repository'], 'timbrydges/bonus-library')
        self.assertEqual(found['bonus-library']['check_profile'], 'nextjs-typescript')
        self.assertEqual(found['factory-test-app']['check_profile'], 'node-test')

    def test_task_ids_split_into_project_and_short_name(self):
        self.assertEqual(projects.split_task('bonus-library-search')[1], 'search')
        record_, short = projects.split_task('factory-test-app-word-count')
        self.assertEqual((record_['name'], short), ('factory-test-app', 'word-count'))
        for bad in ('other-app-x', 'bonus-library-', 'bonus-library-Bad'):
            with self.subTest(bad), self.assertRaises(ValueError):
                projects.split_task(bad)

    def test_attempt_ids_keep_bonus_library_legacy_and_namespace_others(self):
        self.assertEqual(projects.attempt_prefix('bonus-library-search'), 'search')
        self.assertEqual(projects.attempt_prefix('factory-test-app-search'), 'factory-test-app-search')
        self.assertEqual(projects.task_of_attempt('search-001'), 'bonus-library-search')
        self.assertEqual(projects.task_of_attempt('factory-test-app-search-002'), 'factory-test-app-search')
        with self.assertRaises(ValueError):
            projects.task_of_attempt('search')

    def test_task_pattern_matches_only_registered_projects(self):
        import re
        pattern = re.compile(projects.task_pattern())
        self.assertTrue(pattern.fullmatch('factory-test-app-x'))
        self.assertTrue(pattern.fullmatch('bonus-library-x'))
        self.assertFalse(pattern.fullmatch('someone-else-x'))

    def test_invalid_records_fail_closed(self):
        cases = [record('a-app', 'o/r', extra=1), record('a-app', 'o/r', check_profile='sh -c rm'),
                 record('a-app', 'not a repo'), record('a-app', 'o/r', repository_id='1'),
                 dict(record('a-app', 'o/r'), name='other')]
        for item in cases:
            folder = self.registry(dict(item, name=item['name']) if item['name'] == 'a-app' else item)
            path = next(Path(folder).glob('*.json'))
            if item['name'] != 'a-app':
                path.rename(path.with_name('a-app.json'))
            with self.subTest(item), self.assertRaises(ValueError):
                projects.all_projects(folder)
        with self.assertRaises(ValueError):
            projects.all_projects(self.registry(record('a-app', 'o/r'), record('b-app', 'O/R')))
        with self.assertRaises(ValueError):
            projects.all_projects(self.registry(record('app', 'o/a'), record('app-two', 'o/b')))

    def test_intake_accepts_any_registered_repository_and_names_tasks_by_project(self):
        idea = {'idea_id': 'word-frequency', 'repository': 'timbrydges/factory-test-app',
                'target_commit': 'a' * 40, 'source_manifest_digest': 'sha256:' + 'b' * 64,
                'objective': 'Add a word frequency helper', 'requirements': ['Export wordFrequency from src/text.mjs'],
                'allowed_paths': ['src/text.mjs', 'tests/word-frequency.test.mjs'],
                'builder_test': 'tests/word-frequency.test.mjs',
                'acceptance': [{'type': 'exports', 'module': 'src/text.mjs', 'names': ['wordFrequency']}]}
        record_ = task_intake.draft(idea)
        self.assertEqual(record_['task']['task_id'], 'factory-test-app-word-frequency')
        self.assertEqual(record_['task']['repository'], 'timbrydges/factory-test-app')
        self.assertEqual(record_['task']['acceptance_tests'][0]['path'],
                         'tests/factory-acceptance/word-frequency.acceptance.test.mjs')
        self.assertTrue(task_intake.approval_phrase(record_).startswith('Approve task factory-test-app-word-frequency '))
        with self.assertRaises(ValueError):
            task_intake.draft(dict(idea, repository='someone/unregistered'))


if __name__ == '__main__':
    unittest.main()


class ExecutionPathTests(unittest.TestCase):
    def test_node_test_profile_runs_the_whole_suite_and_the_acceptance_tests_only(self):
        from factory_runtime.development_composition import profile_checks
        command = profile_checks('node-test', 'tests/word-frequency.test.mjs',
                                 ('tests/factory-acceptance/word-frequency.acceptance.test.mjs',))
        self.assertEqual(command, ('sh', '-c', 'node --test tests/*.test.mjs '
                                   'tests/factory-acceptance/word-frequency.acceptance.test.mjs'))
        bonus = profile_checks('nextjs-typescript', 'tests/a.test.mjs', ())
        self.assertIn('tsc --noEmit', bonus[2])
        from factory_state.model import StateError
        with self.assertRaises(StateError):
            profile_checks('sh -c anything', 'tests/a.test.mjs', ())

    def test_each_project_has_its_own_image_and_source_configuration(self):
        self.assertEqual(projects.check_image('bonus-library-search'), 'factory-bonus-checks:ef88df95bc3f')
        self.assertTrue(projects.check_image('factory-test-app-x').startswith('factory-node-checks:'))
        self.assertEqual(projects.source_config_name('bonus-library-search'), 'bonus-source-fetch.json')
        self.assertEqual(projects.source_config_name('factory-test-app-x'), 'source-fetch-factory-test-app.json')

    def test_nextjs_profile_is_limited_to_bonus_library_until_per_project_images_exist(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        (Path(tmp.name) / 'other-app.json').write_text(json.dumps(
            record('other-app', 'o/r', check_profile='nextjs-typescript')))
        with self.assertRaises(ValueError):
            projects.all_projects(tmp.name)

    def test_composition_binds_the_task_to_its_registered_repository(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from factory_runtime.development_composition import compose_bonus_host
        from factory_state.model import StateError
        pins = dict(credential_source='env:FACTORY_OPENAI_API_KEY', model_id='gpt-6.1-terra',
                    repository='timbrydges/bonus-library', image_ref='sha256:' + 'b' * 64)
        spec = {'intake_id': 'x', 'repository': 'timbrydges/factory-test-app'}
        for task_id, repository in (('factory-test-app-x', 'timbrydges/bonus-library'),
                                    ('bonus-library-x', 'timbrydges/factory-test-app')):
            with self.subTest(task_id), self.assertRaises(StateError):
                compose_bonus_host('unused', owner_authorized=True, approval=None,
                                   expected_pins=dict(pins, repository=repository), receipt_path=None,
                                   task=SimpleNamespace(task_id=task_id, activation_id='t'),
                                   contract_bytes=json.dumps(spec).encode(), snapshot=None,
                                   pricing_source=Mock(), clock=Mock())
