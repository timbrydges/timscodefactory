"""Registered Factory projects: one owner-merged record per repository.

``factory/runner/projects/<name>.json`` names the repository (and its numeric id,
so a renamed or replaced repository fails closed), the GitHub App installation
that reads its source, and a ``check_profile``. Profiles are trusted code here,
never data: a record only chooses among them, so no project file can inject a
sandbox command. Task ids are ``<project>-<short name>``.
"""
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = ROOT / 'factory' / 'runner' / 'projects'
NAME = re.compile(r'[a-z][a-z0-9-]{1,38}[a-z0-9]')
REPOSITORY = re.compile(r'[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}')
FIELDS = {'kind', 'name', 'repository', 'repository_id', 'installation_id', 'check_profile'}
# Check profiles: the repository's own gates, run offline in the sandbox, then the tests.
PROFILES = {'nextjs-typescript', 'node-test'}
# Modules the generated acceptance tests may import directly under each profile.
BEHAVIOR_HINT = {'nextjs-typescript': 'src/lib/*.ts', 'node-test': 'src/*.mjs'}


def behavior_module(profile, module):
    if profile == 'nextjs-typescript':
        # Plain TypeScript run under node --experimental-strip-types; no aliases or JSX.
        return module.startswith('src/lib/') and module.endswith('.ts')
    return profile == 'node-test' and module.startswith('src/') and module.endswith(('.mjs', '.js'))


def _valid(record, name):
    if type(record) is not dict or set(record) != FIELDS or record['kind'] != 'factory_project_v1':
        raise ValueError(f'project {name}: unexpected fields')
    if record['name'] != name or not NAME.fullmatch(name):
        raise ValueError(f'project {name}: name must match its file')
    if type(record['repository']) is not str or not REPOSITORY.fullmatch(record['repository']):
        raise ValueError(f'project {name}: owner/repository required')
    for key in ('repository_id', 'installation_id'):
        if type(record[key]) is not int or record[key] <= 0:
            raise ValueError(f'project {name}: {key} must be a positive integer')
    if record['check_profile'] not in PROFILES:
        raise ValueError(f'project {name}: unknown check profile')
    return record


def all_projects(registry=None):
    """{name: record} for every registered project; any invalid record fails the whole read."""
    folder = Path(registry or REGISTRY)
    found = {}
    for path in sorted(folder.glob('*.json')):
        found[path.stem] = _valid(json.loads(path.read_bytes()), path.stem)
    repositories = [p['repository'].lower() for p in found.values()]
    if len(set(repositories)) != len(repositories):
        raise ValueError('two projects name the same repository')
    names = sorted(found)
    if any(a != b and b.startswith(a + '-') for a in names for b in names):
        raise ValueError('a project name may not prefix another (task ids would be ambiguous)')
    return found


def get(name, registry=None):
    projects = all_projects(registry)
    if name not in projects:
        raise ValueError(f'unknown project {name}')
    return projects[name]


def by_repository(repository, registry=None):
    for record in all_projects(registry).values():
        if record['repository'].lower() == str(repository).lower():
            return record
    raise ValueError(f'{repository} is not a registered project')


def split_task(task_id, registry=None):
    """(project record, short name) for a task id such as ``bonus-library-search``."""
    for name, record in all_projects(registry).items():
        short = str(task_id).removeprefix(name + '-')
        if short != task_id and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,79}', short):
            return record, short
    raise ValueError(f'{task_id} does not belong to a registered project')


def task_pattern(registry=None, short=r'[a-z0-9-]{1,80}'):
    """Regex source matching any registered project's task id."""
    names = sorted(all_projects(registry), key=len, reverse=True)
    return '(?:%s)-%s' % ('|'.join(map(re.escape, names)), short)


def task_id_for(repository, idea_id, registry=None):
    """Task id for an idea on a repository: ``<project>-<idea id without that prefix>``."""
    name = by_repository(repository, registry)['name']
    return f"{name}-{str(idea_id).removeprefix(name + '-')}"


def short_name(task_id, registry=None):
    return split_task(task_id, registry)[1]


# Bonus Library predates the registry: its attempt ids drop the project name
# (``search-001``). Every other project keeps it (``factory-test-app-search-001``),
# so attempt ids and factory/<attempt> branches never collide across projects.
LEGACY_ATTEMPT_PREFIX = {'bonus-library'}


def attempt_prefix(task_id, registry=None):
    record, short = split_task(task_id, registry)
    return short if record['name'] in LEGACY_ATTEMPT_PREFIX else task_id


def task_of_attempt(attempt_id, registry=None):
    """The task id an attempt id belongs to (``<prefix>-NNN``)."""
    stem = re.fullmatch(r'([a-z0-9-]{1,120})-[0-9]{3}', str(attempt_id))
    if not stem:
        raise ValueError(f'{attempt_id} is not an attempt id')
    stem = stem.group(1)
    for name in sorted(all_projects(registry), key=len, reverse=True):
        if name not in LEGACY_ATTEMPT_PREFIX and stem.startswith(name + '-'):
            return stem
    return 'bonus-library-' + stem


# Sandbox check images, built in the runner by scripts/build_bonus_check_image.py.
NODE_BASE = 'node@sha256:4b150b48b4116e2a22f2c39cc27025fbf4f153e2078fd3b14d159fdb5c7279da'
IMAGES = {'nextjs-typescript': 'factory-bonus-checks:ef88df95bc3f',
          'node-test': 'factory-node-checks:' + NODE_BASE.split(':')[1][:12]}


IMAGE_TAG = re.compile(r'factory-checks-[a-z][a-z0-9-]{1,38}[a-z0-9]:[0-9a-f]{12}')
CHECK_IMAGES = 'check-images.json'  # In the runner root: {project: tag}, written by the image build.


def check_image(task_id, registry=None, runner_root=None):
    """The sandbox image holding the task's project dependencies.

    npm projects use the per-project image built this run from the project's own
    package-lock.json (``<runner root>/check-images.json``). Without one, Bonus Library
    falls back to its pinned image (owner PC); any other npm project fails closed."""
    record = split_task(task_id, registry)[0]
    if record['check_profile'] != 'nextjs-typescript':
        return IMAGES[record['check_profile']]
    path = Path(runner_root) / CHECK_IMAGES if runner_root else None
    try:
        tag = json.loads(path.read_bytes()).get(record['name']) if path else None
    except (OSError, ValueError, AttributeError):
        tag = None
    if type(tag) is str and IMAGE_TAG.fullmatch(tag) and tag.startswith(f"factory-checks-{record['name']}:"):
        return tag
    if record['name'] == 'bonus-library':
        return IMAGES['nextjs-typescript']
    raise ValueError(f"project {record['name']}: no dependency image was built this run")


def source_config_name(task_id, registry=None):
    """Runner-root file holding the project's private source fetch configuration."""
    name = split_task(task_id, registry)[0]['name']
    return 'bonus-source-fetch.json' if name == 'bonus-library' else f'source-fetch-{name}.json'
