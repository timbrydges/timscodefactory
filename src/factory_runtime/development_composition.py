"""Trusted one-attempt task composition; no external IO on construction.

Only the operator supplies approval and source pins. No dynamic plugins, commands,
credential lookup names or cloud adapters are accepted from the task queue.
"""
from decimal import Decimal
import json
from .development_profile import TaskExecutionProfile
from factory_state.model import StateError
from .development_approval import compose_approved_host
from . import approved_models
from .diagnostics import RedactedDiagnosticCapture
from .docker_sandbox import DockerSandboxAdapter, DockerSandboxPolicy
from .openai_provider import OpenAIResponsesProviderInvoker, OpenAIProviderPolicy
from .provider_broker_service import ResolvedProviderTarget
from .provider_credentials import EnvironmentProviderCredentialLeaseSource
from .provider_http_transport import DirectAnthropicTransport, DirectGoogleTransport, DirectOpenAITransport
from .google_review_provider import GoogleQAReviewInvoker, GoogleQAPolicy
from .anthropic_provider import AnthropicMessagesReviewInvoker, AnthropicReviewPolicy
from .workload_identity_response import RenewableCredentialBinding


# The repository's own CI gates, run offline against dependencies baked into the
# pinned check image at /deps (scripts/build_bonus_check_image.py), followed by the
# builder's tests and the contract-owned acceptance tests. Paths are fixed here.
RESPONSE_LIMIT = 1024 * 1024


def bonus_repository_checks(builder_test, acceptance_tests, *, full_suite=False):
    # full_suite also runs every existing tests/*.test.mjs (what the repository's CI runs),
    # so a change that breaks another test cannot pass the sandbox and reach a pull request.
    tests = (('tests/*.test.mjs',) if full_suite else ()) + (
        () if full_suite and builder_test.count('/') == 1 else (builder_test,))
    return ('sh', '-c',
        'ln -s /deps/node_modules node_modules'
        ' && NEXT_TELEMETRY_DISABLED=1 ./node_modules/.bin/next typegen'
        ' && ./node_modules/.bin/tsc --noEmit'
        ' && ./node_modules/.bin/eslint'
        ' && node --experimental-strip-types --test ' + ' '.join((*tests, *acceptance_tests)))


def node_repository_checks(builder_test, acceptance_tests):
    # node-test profile: a dependency-free Node project. Every tests/*.test.mjs (what the
    # repository's CI runs, the builder's test included) plus the contract-owned acceptance tests.
    tests = ('tests/*.test.mjs', *(() if builder_test.count('/') == 1 else (builder_test,)))
    return ('sh', '-c', 'node --test ' + ' '.join((*tests, *acceptance_tests)))


def profile_checks(profile, builder_test, acceptance_tests):
    """The trusted sandbox command for a registered project's check profile."""
    if profile == 'nextjs-typescript':
        return bonus_repository_checks(builder_test, acceptance_tests, full_suite=True)
    if profile == 'node-test':
        return node_repository_checks(builder_test, acceptance_tests)
    raise StateError('unknown check profile')


BONUS_REPOSITORY_CHECKS = bonus_repository_checks('tests/library-pagination.test.mjs',
    ('tests/factory-acceptance/library-pagination.acceptance.test.mjs',))

# Trusted per-task profiles: required changed paths and the exact sandbox command.
BONUS_TASKS = {
    'bonus-library-pagination': (
        ('src/app/dashboard/page.tsx', 'src/lib/library-pagination.ts',
         'tests/library-pagination.test.mjs'),
        BONUS_REPOSITORY_CHECKS),
    'bonus-library-search': (
        ('src/app/dashboard/page.tsx', 'src/lib/library-search.ts',
         'tests/library-search.test.mjs'),
        bonus_repository_checks('tests/library-search.test.mjs',
            ('tests/factory-acceptance/library-search.acceptance.test.mjs',))),
    'bonus-library-ai-cover-prompt': (
        ('src/lib/ai-cover.ts', 'tests/ai-cover.test.mjs'),
        bonus_repository_checks('tests/ai-cover.test.mjs',
            ('tests/factory-acceptance/ai-cover.acceptance.test.mjs',))),
    # ai-cover.ts is visible for reference; its existing acceptance tests must still pass.
    'bonus-library-ai-cover-budget': (
        ('src/lib/ai-cover-budget.ts', 'tests/ai-cover-budget.test.mjs'),
        bonus_repository_checks('tests/ai-cover-budget.test.mjs',
            ('tests/factory-acceptance/ai-cover-budget.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover.acceptance.test.mjs'))),
    # Reference-only modules stay unchanged; their acceptance tests run alongside.
    'bonus-library-ai-cover-service': (
        ('src/lib/ai-cover-service.ts', 'tests/ai-cover-service.test.mjs'),
        bonus_repository_checks('tests/ai-cover-service.test.mjs',
            ('tests/factory-acceptance/ai-cover-service.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-budget.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover.acceptance.test.mjs'))),
    'bonus-library-ai-cover-backend': (
        ('src/lib/ai-cover-backend.ts', 'tests/ai-cover-backend.test.mjs'),
        bonus_repository_checks('tests/ai-cover-backend.test.mjs',
            ('tests/factory-acceptance/ai-cover-backend.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-service.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-budget.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover.acceptance.test.mjs'))),
    # Server wiring cannot run under Node tests; its Factory test pins the source and
    # tsc/eslint check types, with the earlier AI-cover acceptance tests alongside.
    'bonus-library-ai-cover-wiring': (
        ('src/lib/ai-cover-aws.ts', 'src/app/api/cover/route.ts'),
        bonus_repository_checks('tests/factory-acceptance/ai-cover-wiring.acceptance.test.mjs',
            ('tests/factory-acceptance/ai-cover-backend.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-service.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-budget.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover.acceptance.test.mjs'))),
    # Large task (input_class "large"): retires the Stability-format acceptance tests.
    'bonus-library-ai-cover-openai': (
        ('src/lib/ai-cover.ts', 'src/lib/ai-cover-budget.ts', 'tests/ai-cover.test.mjs',
         'tests/ai-cover-service.test.mjs'),
        bonus_repository_checks('tests/ai-cover.test.mjs',
            ('tests/ai-cover-service.test.mjs',
             'tests/factory-acceptance/ai-cover-openai.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-service-openai.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-backend-openai.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-wiring.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-ui.acceptance.test.mjs'))),
    'bonus-library-ai-cover-openai-wiring': (
        ('src/lib/ai-cover.ts', 'src/lib/ai-cover-aws.ts', 'src/app/api/cover/route.ts'),
        bonus_repository_checks('tests/ai-cover.test.mjs',
            ('tests/factory-acceptance/ai-cover-wiring-openai.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-openai.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-service-openai.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-backend-openai.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-ui.acceptance.test.mjs'))),
    'bonus-library-ai-cover-preview': (
        ('src/app/dashboard/ai-cover-generator.tsx', 'src/app/dashboard/draft-review.tsx', 'src/app/globals.css'),
        bonus_repository_checks('tests/ai-cover.test.mjs',
            ('tests/factory-acceptance/ai-cover-preview.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-ui.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-wiring-openai.acceptance.test.mjs'))),
    'bonus-library-ai-cover-unique-path': (
        ('src/lib/ai-cover-backend.ts',),
        bonus_repository_checks('tests/ai-cover-backend.test.mjs',
            ('tests/factory-acceptance/ai-cover-backend-unique.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-service-openai.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-openai.acceptance.test.mjs'))),
    # New files only; bonus-library-library-page wires the component in afterwards.
    'bonus-library-library-browser': (
        ('src/app/dashboard/library-browser.tsx', 'src/app/dashboard/library-browser.css'),
        bonus_repository_checks('tests/library-search.test.mjs',
            ('tests/factory-acceptance/library-browser.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-preview.acceptance.test.mjs'))),
    'bonus-library-library-page': (
        ('src/app/dashboard/page.tsx',),
        bonus_repository_checks('tests/library-search.test.mjs',
            ('tests/factory-acceptance/library-page.acceptance.test.mjs',
             'tests/factory-acceptance/library-browser.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-preview.acceptance.test.mjs'))),
    'bonus-library-library-helpers': (
        ('src/lib/library-status.ts', 'src/lib/library-sort.ts', 'src/lib/library-title.ts'),
        bonus_repository_checks('tests/library-search.test.mjs',
            ('tests/factory-acceptance/library-helpers.acceptance.test.mjs',
             'tests/factory-acceptance/library-page.acceptance.test.mjs',
             'tests/factory-acceptance/library-browser.acceptance.test.mjs'))),
    'bonus-library-library-toolbar': (
        ('src/app/dashboard/page.tsx', 'src/lib/library-search.ts', 'src/app/dashboard/library-browser.css'),
        bonus_repository_checks('tests/library-search.test.mjs',
            ('tests/factory-acceptance/library-toolbar.acceptance.test.mjs',
             'tests/factory-acceptance/library-helpers.acceptance.test.mjs',
             'tests/factory-acceptance/library-page.acceptance.test.mjs',
             'tests/factory-acceptance/library-browser.acceptance.test.mjs',
             'tests/factory-acceptance/library-search.acceptance.test.mjs'))),
    'bonus-library-title-suggestion': (
        ('src/app/dashboard/draft-review.tsx',),
        bonus_repository_checks('tests/library-search.test.mjs',
            ('tests/factory-acceptance/library-title-button.acceptance.test.mjs',
             'tests/factory-acceptance/library-helpers.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-ui.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-preview.acceptance.test.mjs'))),
    'bonus-library-library-archive': (
        ('supabase/migrations/20261113000000_owner_archive.sql', 'src/app/dashboard/archive-control.tsx',
         'src/lib/library-search.ts', 'src/app/dashboard/page.tsx', 'src/app/dashboard/library-browser.css'),
        bonus_repository_checks('tests/library-search.test.mjs',
            ('tests/factory-acceptance/library-archive.acceptance.test.mjs',
             'tests/factory-acceptance/library-toolbar.acceptance.test.mjs',
             'tests/factory-acceptance/library-helpers.acceptance.test.mjs',
             'tests/factory-acceptance/library-page.acceptance.test.mjs',
             'tests/factory-acceptance/library-search.acceptance.test.mjs'))),
    'bonus-library-bulk-covers': (
        ('src/app/dashboard/bulk-cover-generator.tsx', 'src/app/dashboard/page.tsx',
         'src/app/dashboard/library-browser.css'),
        bonus_repository_checks('tests/library-search.test.mjs',
            ('tests/factory-acceptance/library-bulk-covers.acceptance.test.mjs',
             'tests/factory-acceptance/library-archive.acceptance.test.mjs',
             'tests/factory-acceptance/library-toolbar.acceptance.test.mjs',
             'tests/factory-acceptance/library-page.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-ui.acceptance.test.mjs'))),
    'bonus-library-ai-cover-ui': (
        ('src/app/dashboard/ai-cover-generator.tsx', 'src/app/dashboard/draft-review.tsx'),
        bonus_repository_checks('tests/factory-acceptance/ai-cover-ui.acceptance.test.mjs',
            ('tests/factory-acceptance/ai-cover-wiring.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover-service.acceptance.test.mjs',
             'tests/factory-acceptance/ai-cover.acceptance.test.mjs'))),
}


def _approved_model_ids():
    try:
        return set(approved_models.load()[1])
    except (OSError, ValueError):
        return set()  # Fail closed: no model is approved without a valid list.


ANTHROPIC_CREDENTIAL_SOURCE = 'env:FACTORY_ANTHROPIC_API_KEY'


def _independent_reviewer(pins, pricing_source):
    """The pinned Anthropic reviewer; any other pin fails closed."""
    try:
        approved = approved_models.load_reviewers()
    except (OSError, ValueError):
        approved = {}
    model_id = pins['reviewer_model_id']
    if (approved.get(model_id, (None,))[0] != 'anthropic'
            or pins.get('reviewer_credential_source') != ANTHROPIC_CREDENTIAL_SOURCE):
        raise StateError('unsupported independent reviewer composition')
    credential = EnvironmentProviderCredentialLeaseSource(environment_variable='FACTORY_ANTHROPIC_API_KEY',
        provider_family='anthropic', audience='api.anthropic.com')
    transport = DirectAnthropicTransport(enabled=True,
        max_request_bytes=pins['max_request_bytes'], max_response_bytes=RESPONSE_LIMIT)
    reviewer = AnthropicMessagesReviewInvoker(credential, pricing_source, transport,
        policy=AnthropicReviewPolicy(live_enabled=True, max_request_bytes=pins['max_request_bytes'],
            max_response_bytes=RESPONSE_LIMIT, timeout_seconds=180,
            # Same 4096-token review allowance as the OpenAI reviewer, so the
            # approved reviewer cap still covers the worst case.
            max_output_tokens=min(pins['max_output_tokens'], 4096), effort='low'))
    return reviewer, ResolvedProviderTarget(provider_family='anthropic', model_id=model_id,
                                            selector_version='development-pinned-v1')


def _intake_profile(spec, pins, check_profile='nextjs-typescript'):
    """Profile for an owner-approved generated task: the fixed check template, its own tests.

    Generated tasks always require the independent reviewer named in the contract.
    """
    from .task_intake import check_paths
    if spec.get('reviewer_model') is None or pins.get('reviewer_model_id') != spec['reviewer_model']:
        raise StateError('generated tasks require their independent reviewer')
    if pins.get('qa_model_id') != spec.get('qa_model'):
        raise StateError('generated task QA reviewer differs from its pins')
    try:
        builder_test, acceptance = check_paths(spec)
    except (KeyError, TypeError, ValueError):
        raise StateError('generated task profile is invalid') from None
    # Reference-only files are shown to the builder but are not changes it must deliver.
    references = set(spec.get('reference_paths', []))
    required = tuple(p for p in spec['allowed_paths'] if p not in references)
    return required, profile_checks(check_profile, builder_test, acceptance)


GOOGLE_CREDENTIAL_SOURCE = 'env:FACTORY_GOOGLE_API_KEY'


def _google_qa(pins, pricing_source):
    """The pinned Google QA reviewer; any other pin fails closed."""
    try:
        approved = approved_models.load_reviewers(section='qa_reviewers', providers=approved_models.QA_PROVIDERS)
    except (OSError, ValueError):
        approved = {}
    model_id = pins['qa_model_id']
    if (approved.get(model_id, (None,))[0] != 'google' or 'reviewer_model_id' not in pins
            or pins.get('qa_credential_source') != GOOGLE_CREDENTIAL_SOURCE):
        raise StateError('unsupported Google QA composition')
    credential = EnvironmentProviderCredentialLeaseSource(environment_variable='FACTORY_GOOGLE_API_KEY',
        provider_family='google', audience='generativelanguage.googleapis.com')
    transport = DirectGoogleTransport(enabled=True,
        max_request_bytes=pins['max_request_bytes'], max_response_bytes=RESPONSE_LIMIT)
    qa = GoogleQAReviewInvoker(credential, pricing_source, transport,
        policy=GoogleQAPolicy(live_enabled=True, max_request_bytes=pins['max_request_bytes'],
            max_response_bytes=RESPONSE_LIMIT, timeout_seconds=180,
            max_output_tokens=min(pins['max_output_tokens'], 4096)))
    return qa, ResolvedProviderTarget(provider_family='google', model_id=model_id,
                                      selector_version='development-pinned-v1')


def compose_bonus_host(directory, *, approval, expected_pins, receipt_path,
                       task, contract_bytes, snapshot, pricing_source, clock,
                       owner_authorized=False):
    if owner_authorized is not True:
        raise StateError('explicit human authorization required')
    pins = expected_pins
    from . import projects
    try:
        project = projects.by_repository(pins['repository'])
        owner, _ = projects.split_task(task.task_id)
    except (KeyError, ValueError):
        raise StateError('unsupported acceptance composition') from None
    spec = json.loads(contract_bytes)
    legacy = project['name'] == 'bonus-library' and task.task_id in BONUS_TASKS
    if (pins['credential_source'] != 'env:FACTORY_OPENAI_API_KEY'
            or pins['model_id'] not in _approved_model_ids()
            or owner['repository'] != project['repository']
            or (not legacy and ('intake_id' not in spec or spec.get('repository') != project['repository']))):
        raise StateError('unsupported acceptance composition')
    required, command = (BONUS_TASKS[task.task_id] if legacy
                         else _intake_profile(spec, pins, project['check_profile']))
    # The fixed command must run exactly the contract's acceptance tests.
    if any(item['path'] not in command[2] for item in spec.get('acceptance_tests', [])):
        raise StateError('contract acceptance tests differ from the trusted profile')
    return _compose_host(directory, approval=approval, expected_pins=pins,
        receipt_path=receipt_path, task=task, contract_bytes=contract_bytes,
        snapshot=snapshot, pricing_source=pricing_source, clock=clock,
        profile=TaskExecutionProfile(project['repository'], task.task_id, required,
                                     command, timeout_seconds=60),
        bind_profile=False)


def compose_task_host(directory, *, profile, approval, expected_pins, receipt_path,
                      task, contract_bytes, snapshot, pricing_source, clock,
                      owner_authorized=False, credential_binding=None):
    # Profile must be supplied by the trusted operator, never generated task text.
    if owner_authorized is not True or type(profile) is not TaskExecutionProfile:
        raise StateError('explicit human authorization and trusted profile required')
    if expected_pins.get('model_id') not in _approved_model_ids():
        raise StateError('unsupported provider composition')
    credential = None
    if credential_binding is None:
        if expected_pins.get('credential_source') != 'env:FACTORY_OPENAI_API_KEY':
            raise StateError('explicit renewable credential binding required')
    else:
        if (type(credential_binding) is not RenewableCredentialBinding
                or expected_pins.get('credential_source') != credential_binding.source_pin
                or credential_binding.ledger.authorization.target != ResolvedProviderTarget(
                    'openai', expected_pins['model_id'], 'development-pinned-v1')):
            raise StateError('credential binding differs from approved source')
        credential = credential_binding.compose(clock=clock)
    profile.validate_binding(pins=expected_pins, task=task, contract_bytes=contract_bytes)
    return _compose_host(directory, approval=approval, expected_pins=expected_pins,
        receipt_path=receipt_path, task=task, contract_bytes=contract_bytes,
        snapshot=snapshot, pricing_source=pricing_source, clock=clock,
        profile=profile, bind_profile=True, credential=credential)


def _compose_host(directory, *, approval, expected_pins, receipt_path, task,
                  contract_bytes, snapshot, pricing_source, clock, profile, bind_profile,
                  credential=None):
    pins = expected_pins
    policy = DockerSandboxPolicy(image_ref=pins['image_ref'])
    if credential is None:
        credential = EnvironmentProviderCredentialLeaseSource()
    # Response size does not change spend (output tokens are capped); a larger limit
    # keeps an already-billed complete-file proposal parseable and reconcilable.
    transport = DirectOpenAITransport(enabled=True,
        max_request_bytes=pins['max_request_bytes'], max_response_bytes=RESPONSE_LIMIT)
    def adapter(workload):
        return OpenAIResponsesProviderInvoker(credential, pricing_source, transport,
            policy=OpenAIProviderPolicy(live_enabled=True, workload=workload,
                max_request_bytes=pins['max_request_bytes'], max_response_bytes=RESPONSE_LIMIT,
                timeout_seconds=180,
                # Bounded acceptance attempt: reserve more of the unchanged
                # output allowance for the structured decision rather than reasoning.
                # This behavior is bound by the approved source commit.
                reasoning_effort='low',
                # Review returns a verdict/findings, not a full implementation.
                # Its smaller output allowance leaves room for before/after input.
                max_output_tokens=(min(pins['max_output_tokens'], 4096)
                    if workload == 'task_review' else pins['max_output_tokens'])))
    reviewer, reviewer_target = adapter('task_review'), None
    if 'reviewer_model_id' in pins:
        reviewer, reviewer_target = _independent_reviewer(pins, pricing_source)
    qa_options = {}
    if 'qa_model_id' in pins:
        qa, qa_target = _google_qa(pins, pricing_source)
        qa_options = dict(qa=qa, qa_target=qa_target, qa_cap=Decimal(pins['qa_cap']))
    command = profile.test_command
    delivery = profile.delivery
    def request(candidate):
        return candidate.request(request_id='task-tests' if bind_profile else 'pagination-tests', lease_id=task.activation_id,
            role_id='isolated-tests', command=command,
            environment_digest=policy.environment_digest, timeout_seconds=profile.timeout_seconds,
            expected_runner_identity=policy.runner_identity)
    capture = RedactedDiagnosticCapture()
    return compose_approved_host(directory, approval=approval, expected_pins=pins,
        receipt_path=receipt_path, now=clock(), owner_authorized=True,
        task=task, contract_bytes=contract_bytes, snapshot=snapshot,
        builder=adapter('task_implementation'), reviewer=reviewer, reviewer_target=reviewer_target,
        **qa_options,
        target=ResolvedProviderTarget(provider_family='openai', model_id=pins['model_id'],
                                      selector_version='development-pinned-v1'),
        builder_cap=Decimal(pins['builder_cap']), reviewer_cap=Decimal(pins['reviewer_cap']),
        total_cap=Decimal(pins['total_cap']), request_for=request,
        sandbox_for=lambda candidate: DockerSandboxAdapter(candidate.workspace, policy,
                                                           diagnostic_capture=capture),
        diagnostics=capture,
        clock=clock, delivery=delivery,
        **({'execution_profile': profile} if bind_profile else {}))
