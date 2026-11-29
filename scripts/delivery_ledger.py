"""Factory delivery ledger, rebuilt from the target repository's git history.

  python scripts/delivery_ledger.py --repo <clone> [--since <commit>]

Every Factory delivery that reached main carries, in its commit message, the
attempt id, artifact and review digests and (since stage evidence was added)
one ``Factory-Stages:`` line with each stage's provider, model, outcome and cost.
This command lists those deliveries and totals them, so evidence comes from
immutable merge history rather than hand-edited records. Read-only.
"""
import argparse
from decimal import Decimal
import json
import re
import subprocess

ATTEMPT = re.compile(r'^Factory attempt ([a-z0-9-]+); reviewer verdict (APPROVE|REJECT)\.$', re.M)
ARTIFACT = re.compile(r'^Artifact: (sha256:[0-9a-f]{64})$', re.M)
STAGES = re.compile(r'^Factory-Stages: (\[.*\])$', re.M)
TOTAL = re.compile(r'^Factory-Total-USD: ([0-9.]+)$', re.M)


def history(repo, ref='origin/main', since=None):
    span = f'{since}..{ref}' if since else ref
    raw = subprocess.run(['git', '-C', str(repo), 'log', '--format=%H%x00%cI%x00%B%x01', span],
                         check=True, capture_output=True, text=True).stdout
    for entry in raw.split('\x01'):
        if entry.strip():
            sha, when, body = entry.strip('\n').split('\x00', 2)
            yield sha, when, body


def deliveries(commits):
    found = []
    for sha, when, body in commits:
        attempt = ATTEMPT.search(body)
        if not attempt:
            continue
        record = {'commit': sha, 'committed_at': when, 'attempt': attempt.group(1),
                  'verdict': attempt.group(2), 'title': body.splitlines()[0][:200]}
        artifact = ARTIFACT.search(body)
        if artifact:
            record['artifact'] = artifact.group(1)
        stages = STAGES.search(body)
        if stages:
            try:
                record['stages'] = json.loads(stages.group(1))
                record['providers'] = sorted({s['provider'] for s in record['stages']})
            except (ValueError, KeyError, TypeError):
                record['stages_unreadable'] = True
        total = TOTAL.search(body)
        if total:
            record['total_usd'] = total.group(1)
        found.append(record)
    return found


def summary(records):
    priced = [r for r in records if 'total_usd' in r]
    return {'deliveries': len(records), 'with_cost_evidence': len(priced),
            'total_usd': str(sum((Decimal(r['total_usd']) for r in priced), Decimal(0))),
            'three_provider_reviews': sum(1 for r in records if len(r.get('providers', [])) >= 3)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--repo', required=True)
    parser.add_argument('--since')
    parser.add_argument('--ref', default='origin/main')
    args = parser.parse_args(argv)
    records = deliveries(history(args.repo, args.ref, args.since))
    print(json.dumps({'summary': summary(records), 'deliveries': records}, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
