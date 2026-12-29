"""Advance a multi-task feature: draft each task whose dependencies have merged.

  python scripts/feature_pipeline.py advance --feature <feature_id> --repo <clone of the target repository>

The feature file ``factory/intake/features/<feature_id>.json`` holds the unpinned
ideas (``task_plan`` format). ``advance`` fetches the repository's main, takes
its exact commit and source manifest, works out which feature tasks have merged
(their Factory-owned acceptance test is on main), plans the order, and drafts
every task that is now ready and not yet drafted, pinned to that commit, as
PENDING_APPROVAL. It prints each approval phrase. It never approves, runs,
merges or spends; the owner's phrase still gates every task.
"""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from factory_runtime import task_intake, task_plan  # noqa: E402
from factory_runtime.private_source import snapshot_manifest_digest  # noqa: E402
from factory_runtime.repository_snapshot import read_repository_snapshot  # noqa: E402

FEATURES = ROOT / 'factory' / 'intake' / 'features'
INTAKE = ROOT / 'factory' / 'intake'


def task_id(idea_id, repository='timbrydges/bonus-library'):
    from factory_runtime import projects
    return projects.task_id_for(repository, idea_id)


def main_commit(repo, fetch=True):
    if fetch:
        subprocess.run(['git', '-C', str(repo), 'fetch', '-q', 'origin', 'main'], check=True, timeout=120)
    return subprocess.run(['git', '-C', str(repo), 'rev-parse', 'origin/main'], check=True,
                          capture_output=True, text=True).stdout.strip()


def merged_tasks(snapshot, ideas, repository='timbrydges/bonus-library'):
    """A task has merged once its Factory-owned acceptance test is on main."""
    paths = {f.path for f in snapshot.files}
    return {i['idea_id'] for i in ideas
            if task_intake.acceptance_path(task_id(i['idea_id'], repository)) in paths}


def advance(feature_id, repo, *, features=FEATURES, intake=INTAKE, fetch=True):
    feature = json.loads((Path(features) / f'{feature_id}.json').read_bytes())
    commit = main_commit(repo, fetch)
    snapshot = read_repository_snapshot(repo, repository=feature['repository'], commit=commit)
    manifest = snapshot_manifest_digest(snapshot)
    sizes = {f.path: len(f.content) for f in snapshot.files}
    feature = copy.deepcopy(feature)
    paths = set(sizes)
    for raw in feature['ideas']:
        if task_intake.acceptance_path(task_id(raw['idea_id'], feature['repository'])) in paths:
            continue  # Merged: never drafted again, so today's (grown) files must not resize it.
        # Size the plan from the files on main: an existing large file must pick the
        # large input class (or a split), not the 4 KB new-file guess.
        raw['source_file_bytes'] = {p: sizes[p] for p in [*raw['allowed_paths'], *raw.get('reference_paths', [])]
                                    if p in sizes}
    # A plan's budget and attempt limit are for plan approval; the task plan is the ideas alone.
    plan = task_plan.plan({k: feature[k] for k in ('feature_id', 'repository', 'ideas') if k in feature})
    merged = merged_tasks(snapshot, plan['tasks'], feature['repository'])
    drafted, waiting = [], []
    for idea in task_plan.next_ready(plan, merged=merged, main_commit=commit, manifest_digest=manifest):
        record_path = Path(intake) / f"{task_id(idea['idea_id'], feature['repository'])}.json"
        if record_path.exists():
            waiting.append({'task': task_id(idea['idea_id'], feature['repository']), 'status': json.loads(record_path.read_bytes())['status']})
            continue
        idea = copy.deepcopy(idea)
        # A task may read (never change) the source files its merged dependencies created,
        # e.g. a helper module an editor task must call.
        tasks_by_id = {t['idea_id']: t for t in plan['tasks']}
        refs = list(idea.get('reference_paths', []))
        for dependency in idea.get('depends_on', []):
            for path in tasks_by_id.get(dependency, {}).get('allowed_paths', []):
                if (path.startswith('src/') and path in sizes and path not in idea['allowed_paths']
                        and path not in refs and len(refs) < 8):
                    refs.append(path)
        if refs:
            idea['reference_paths'] = refs
        # Re-measure the files the task may change, at the pinned commit.
        idea['source_file_bytes'] = {p: sizes[p] for p in [*idea['allowed_paths'], *idea.get('reference_paths', [])]
                                     if p in sizes}
        if idea.get('reference_paths'):
            import hashlib
            contents = {f.path: f.content for f in snapshot.files}
            missing = [p for p in idea['reference_paths'] if p not in contents]
            if missing:
                raise ValueError(f'reference file {missing[0]} is not on main')
            idea['reference_sha256'] = {p: hashlib.sha256(contents[p]).hexdigest() for p in idea['reference_paths']}
        record = task_intake.draft(idea)
        Path(intake).mkdir(parents=True, exist_ok=True)
        with record_path.open('x') as handle:
            handle.write(json.dumps(record, indent=2, sort_keys=True) + '\n')
        drafted.append({'task': record['task']['task_id'], 'approval_phrase': task_intake.approval_phrase(record)})
    blocked = [t['idea_id'] for t in plan['tasks'] if t['idea_id'] not in merged
               and not set(t.get('depends_on', [])) <= merged]
    return {'feature': feature_id, 'main_commit': commit, 'source_manifest_digest': manifest,
            'order': plan['order'], 'merged': sorted(merged), 'drafted': drafted,
            'already_drafted': waiting, 'waiting_on_dependencies': blocked}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    a = sub.add_parser('advance')
    a.add_argument('--feature', required=True)
    a.add_argument('--repo', required=True)
    args = parser.parse_args(argv)
    print(json.dumps(advance(args.feature, args.repo), indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
