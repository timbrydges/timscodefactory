"""Owner-run build of the offline Bonus Library check image.

Takes package.json and package-lock.json from the exact pinned commit (via the
owner's own Git login), installs them with `npm ci --ignore-scripts` on a
digest-pinned Node base image, and prints the content-addressed image ID used
by development attempts. The image holds dependencies only; repository source is
mounted per attempt. Building needs network access once; attempts run offline.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

REPOSITORY = 'https://github.com/timbrydges/bonus-library.git'
PINNED_COMMIT = 'ef88df95bc3f046d080af51e3654d2259759072b'
PINNED_BASE = 'node@sha256:4b150b48b4116e2a22f2c39cc27025fbf4f153e2078fd3b14d159fdb5c7279da'
# node-test profile: a dependency-free project needs only Node (and an empty /deps).
NODE_DOCKERFILE = """FROM {base}
RUN mkdir -p /deps/node_modules
"""
DOCKERFILE = """FROM {base}
WORKDIR /deps
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund && npm cache clean --force
"""


def run(args, **kw):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=1800, **kw).stdout


def build(*, commit, base, workdir, runner=run, out=print):
    if not re.fullmatch(r'[0-9a-f]{40}', commit) or not re.fullmatch(r'[^\s@]+@sha256:[0-9a-f]{64}', base):
        raise ValueError('exact commit and digest-pinned base image required')
    work = Path(workdir)
    clone, context = work/'source', work/'context'
    context.mkdir()
    runner(['git', 'clone', '--quiet', '--no-checkout', '--filter=blob:none', REPOSITORY, str(clone)])
    for name in ('package.json', 'package-lock.json'):
        (context/name).write_bytes(runner(['git', '-C', str(clone), 'show', f'{commit}:{name}']).encode('utf-8'))
    (context/'Dockerfile').write_text(DOCKERFILE.format(base=base), encoding='utf-8')
    tag = f'factory-bonus-checks:{commit[:12]}'
    out(f'Building {tag} (installs npm dependencies; this can take a few minutes)...')
    runner(['docker', 'build', '--pull=false', '-t', tag, str(context)])
    image_id = runner(['docker', 'image', 'inspect', tag, '--format', '{{.Id}}']).strip()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('Docker did not report a content-addressed image ID')
    out(f'Built {tag} = {image_id}')
    out(f'Next: run_owner_attempt.py uses --image {tag} by default.')
    return {'tag': tag, 'image_id': image_id}


def build_project(*, name, clone, base, images, workdir, runner=run, out=print):
    """A project's dependency image from its own main clone: tag by the lockfile's SHA-256.

    Records ``{name: tag}`` in ``images`` (the runner root's check-images.json)."""
    if not re.fullmatch(r'[a-z][a-z0-9-]{1,38}[a-z0-9]', name) or not re.fullmatch(r'[^\s@]+@sha256:[0-9a-f]{64}', base):
        raise ValueError('project name and digest-pinned base image required')
    source, context = Path(clone), Path(workdir)/'context'
    context.mkdir()
    for file in ('package.json', 'package-lock.json'):
        path = source/file
        if path.is_symlink() or not path.is_file():
            raise ValueError(f'{name}: {file} is required (npm ci needs a lockfile)')
        (context/file).write_bytes(path.read_bytes())
    lock = hashlib.sha256((context/'package-lock.json').read_bytes()).hexdigest()
    (context/'Dockerfile').write_text(DOCKERFILE.format(base=base), encoding='utf-8')
    tag = f'factory-checks-{name}:{lock[:12]}'
    out(f'Building {tag} from {name} main (installs npm dependencies offline-ready)...')
    runner(['docker', 'build', '--pull=false', '-t', tag, str(context)])
    image_id = runner(['docker', 'image', 'inspect', tag, '--format', '{{.Id}}']).strip()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('Docker did not report a content-addressed image ID')
    path = Path(images)
    known = json.loads(path.read_text()) if path.is_file() else {}
    known[name] = tag
    path.write_text(json.dumps(known, indent=2, sort_keys=True) + '\n')
    out(f'Built {tag} = {image_id}')
    return {'tag': tag, 'image_id': image_id}


def build_node(*, base, workdir, runner=run, out=print):
    if not re.fullmatch(r'[^\s@]+@sha256:[0-9a-f]{64}', base):
        raise ValueError('digest-pinned base image required')
    context = Path(workdir)/'context'
    context.mkdir()
    (context/'Dockerfile').write_text(NODE_DOCKERFILE.format(base=base), encoding='utf-8')
    tag = f"factory-node-checks:{base.split(':')[1][:12]}"
    runner(['docker', 'build', '--pull=false', '-t', tag, str(context)])
    image_id = runner(['docker', 'image', 'inspect', tag, '--format', '{{.Id}}']).strip()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', image_id):
        raise ValueError('Docker did not report a content-addressed image ID')
    out(f'Built {tag} = {image_id}')
    return {'tag': tag, 'image_id': image_id}


def main(argv=None, runner=run):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--owner-authorized', action='store_true')
    parser.add_argument('--commit', default=PINNED_COMMIT)
    parser.add_argument('--base', default=PINNED_BASE)
    parser.add_argument('--profile', choices=('nextjs-typescript', 'node-test'), default='nextjs-typescript')
    parser.add_argument('--project', help="build this project's image from --clone (its main)")
    parser.add_argument('--clone')
    parser.add_argument('--images', help="the runner root's check-images.json")
    args = parser.parse_args(argv)
    if not args.owner_authorized:
        parser.error('explicit owner authorization required')
    with tempfile.TemporaryDirectory(prefix='factory-image-') as workdir:
        if args.project:
            if not (args.clone and args.images):
                parser.error('--project needs --clone and --images')
            build_project(name=args.project, clone=args.clone, base=args.base, images=args.images,
                          workdir=workdir, runner=runner)
        elif args.profile == 'node-test':
            build_node(base=args.base, workdir=workdir, runner=runner)
        else:
            build(commit=args.commit, base=args.base, workdir=workdir, runner=runner)
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except subprocess.CalledProcessError as error:
        print(f'STOPPED: {error.cmd[0]} failed (exit {error.returncode}). {str(error.stderr or "")[-800:]}')
        raise SystemExit(1)
    except Exception as error:
        print(f'STOPPED: {type(error).__name__}: {str(error)[:300]}')
        raise SystemExit(1)
