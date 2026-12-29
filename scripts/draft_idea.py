"""Draft a task from a plain-language feature request (one bounded model call).

  python scripts/draft_idea.py --owner-authorized --repo <clone> --request "Add a ..." \
      --input-price 1.00 --output-price 5.00 [--model gpt-6.1-terra]

Reads FACTORY_OPENAI_API_KEY from the environment. Pins the request to the
repository's current main, asks the approved model for an idea (cap US$0.25),
validates it, saves factory/intake/ideas/<id>.json and drafts the task as
PENDING_APPROVAL. Prints the approval phrase. Nothing is built, approved or
merged here; review the draft and reply with the phrase to approve it.
"""
import argparse
import asyncio
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from factory_runtime import approved_models, idea_drafter, task_intake  # noqa: E402
from factory_runtime.openai_provider import (OpenAIProviderPolicy, OpenAIResponsesProviderInvoker,  # noqa: E402
                                             ProviderPricingQuote)
from factory_runtime.private_source import snapshot_manifest_digest  # noqa: E402
from factory_runtime.provider_broker_service import ResolvedProviderTarget  # noqa: E402
from factory_runtime.provider_credentials import EnvironmentProviderCredentialLeaseSource  # noqa: E402
from factory_runtime.provider_http_transport import DirectOpenAITransport  # noqa: E402
from factory_runtime.repository_snapshot import read_repository_snapshot  # noqa: E402

DRAFT_CAP = Decimal('0.25')
REQUEST_BYTES, OUTPUT_TOKENS = 42020, 4096  # Worst case 42020 x $4/M + 4096 x $20/M < US$0.25.
IDEAS = ROOT / 'factory' / 'intake' / 'ideas'


class Pricing:
    def __init__(self, model_id, input_price, output_price):
        now = datetime.now(timezone.utc)
        self.value = ProviderPricingQuote(model_id, Decimal(input_price), Decimal(output_price),
                                          now, now + timedelta(hours=1), 'owner-checked')

    async def quote(self, *, target):
        return self.value


PLAN_REQUEST_BYTES, PLAN_OUTPUT_TOKENS = 80000, 16000  # Worst case 80000 x $4/M + 16000 x $20/M < US$0.75.


def invoker(model_id, input_price, output_price, workload='idea_drafting'):
    _, ceiling = approved_models.resolve({'model': model_id})
    if Decimal(input_price) > ceiling['input'] or Decimal(output_price) > ceiling['output']:
        raise ValueError('price exceeds the approved maximum for this model')
    plan = workload == 'plan_drafting'
    size, tokens = (PLAN_REQUEST_BYTES, PLAN_OUTPUT_TOKENS) if plan else (REQUEST_BYTES, OUTPUT_TOKENS)
    return OpenAIResponsesProviderInvoker(EnvironmentProviderCredentialLeaseSource(),
        Pricing(model_id, input_price, output_price),
        DirectOpenAITransport(enabled=True, max_request_bytes=size),
        policy=OpenAIProviderPolicy(live_enabled=True, workload=workload, timeout_seconds=180,
            max_request_bytes=size, max_output_tokens=tokens, reasoning_effort='low'))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--owner-authorized', action='store_true')
    parser.add_argument('--repo', required=True)
    parser.add_argument('--request', required=True)
    parser.add_argument('--input-price', required=True)
    parser.add_argument('--output-price', required=True)
    parser.add_argument('--model', default='gpt-6.1-terra')
    parser.add_argument('--repository', default='timbrydges/bonus-library')
    args = parser.parse_args(argv)
    if not args.owner_authorized:
        parser.error('explicit owner authorization required')
    subprocess.run(['git', '-C', args.repo, 'fetch', '-q', 'origin', 'main'], check=True, timeout=120)
    commit = subprocess.run(['git', '-C', args.repo, 'rev-parse', 'origin/main'], check=True,
                            capture_output=True, text=True).stdout.strip()
    snapshot = read_repository_snapshot(args.repo, repository=args.repository, commit=commit)
    target = ResolvedProviderTarget('openai', args.model, 'development-pinned-v1')
    idea, cost = asyncio.run(idea_drafter.draft_idea(args.request, snapshot=snapshot,
        manifest_digest=snapshot_manifest_digest(snapshot),
        invoker=invoker(args.model, args.input_price, args.output_price),
        target=target, max_cost_usd=DRAFT_CAP, model=args.model))
    IDEAS.mkdir(parents=True, exist_ok=True)
    with (IDEAS / f"{idea['idea_id']}.json").open('x') as handle:
        handle.write(json.dumps(idea, indent=2, ensure_ascii=False) + '\n')
    record = task_intake.draft(idea)
    path = ROOT / 'factory' / 'intake' / f"{record['task']['task_id']}.json"
    with path.open('x') as handle:
        handle.write(json.dumps(record, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'status': record['status'], 'task': record['task']['task_id'], 'cost_usd': str(cost),
                      'objective': idea['objective'], 'allowed_paths': idea['allowed_paths'],
                      'approval_phrase': task_intake.approval_phrase(record)}, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
