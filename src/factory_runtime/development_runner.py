"""One claimed development attempt: proposal -> isolated tests -> review artifact.

Trusted composition supplies adapters and authorizations; queue data cannot select
commands, credentials or modules. No production state, PR publishing or retries.
The executable composition shipped with this module is offline replay only.
"""
from dataclasses import asdict
import json
import re

from factory_state.model import StateError
from factory_state.scope import canonical
from .task_candidate import candidate_workspace
from .task_provider import TaskImplementationProtocol, TASK_VALIDATION_FAILURES
from .task_review import TaskReviewProtocol
from .worker import digest
from .repository_snapshot import RepositoryFile, RepositorySnapshot
from .openai_provider import OpenAIProviderProtocolError, PROVIDER_FAILURE_CODES
from .diagnostics import FAILURE_MARKERS, failure_excerpt  # noqa: F401 (re-exported)


SOURCE_MATCH_ERROR = 'edit requires one exact source match in supplied file'


def source_match_finding(decision, files):
    """Name the first edit whose old text does not match exactly once, or None.

    Mirrors the ordered application in ``validate_decision``; only paths and counts
    are reported, never file contents.
    """
    if type(decision) is not dict or decision.get('type') != 'apply_edits' or type(decision.get('edits')) is not list:
        return None
    working = {}
    for number, edit in enumerate(decision['edits'], 1):
        if type(edit) is not dict:
            return None
        path, old, new = edit.get('path'), edit.get('old_text'), edit.get('new_text')
        if type(path) is not str or type(old) is not str or type(new) is not str or path not in files:
            continue
        current = working.get(path, files[path])
        count = current.count(old) if old else 0
        if count != 1:
            return ('Edit %d for %s was rejected before any check ran: its old_text matches %d places '
                    'in the file (after the earlier edits to that file), but it must match exactly one. '
                    'Copy a longer, unique old_text from the supplied file, or combine the edits.'
                    % (number, path[:200], count))
        working[path] = current.replace(old, new, 1)
    return None


DELIVERY_ERROR = 'proposal omits required delivery changes'


def delivery_finding(decision, files, delivery):
    """Name the required paths a proposal leaves unchanged, or None."""
    if (type(decision) is not dict or decision.get('type') != 'apply_edits'
            or type(decision.get('edits')) is not list or type(delivery) is not dict):
        return None
    required = delivery.get('required_changed_paths')
    if type(required) is not list or not all(type(p) is str for p in required):
        return None
    working = {}
    for edit in decision['edits']:
        if type(edit) is not dict or type(edit.get('path')) is not str:
            return None
        path, old, new = edit['path'], edit.get('old_text'), edit.get('new_text')
        if type(old) is not str or type(new) is not str:
            return None
        if path in files:
            working[path] = working.get(path, files[path]).replace(old, new, 1) if old else working.get(path, files[path])
        else:
            working[path] = new
    missing = [p for p in required if working.get(p, files.get(p)) == files.get(p)
               or not str(working.get(p, '')).strip()]
    if not missing:
        return None
    return ('The proposal was rejected before any check ran because it leaves required files '
            'unchanged or empty: %s. Return one complete proposal that changes every required '
            'file named in the specification.' % ', '.join(p[:200] for p in missing[:10]))


def superseded_acceptance_tests(spec, existing):
    """Earlier contract-owned acceptance tests that this owner-reviewed contract retires.

    They are removed from the candidate tree and deleted on publication; the builder can
    never edit them, and the reviewer sees the list in the specification.
    """
    retired = spec.get('superseded_acceptance_tests', [])
    if (type(retired) is not list or len(retired) > 10
            or any(type(p) is not str or not p.startswith('tests/factory-acceptance/')
                   or not p.endswith('.test.mjs') or '..' in p.split('/') or p not in existing
                   or p in spec.get('allowed_paths', []) for p in retired)
            or len(set(retired)) != len(retired)):
        raise StateError('superseded acceptance tests must be existing contract-owned paths')
    return set(retired)


class DevelopmentTaskRunner:
    def __init__(self, queue, *, contract_bytes, snapshot, builder, reviewer,
                 request_for, sandbox_for, save_artifact, clock,
                 builder_identity, reviewer_identity, enabled=False, delivery=None, save_test_evidence=None,
                 repair_rounds=0, repair_builder=None, repair_reviewer=None, save_repair_test_evidence=None,
                 diagnostics=None, repair_edits_input_limit=None, repair_output_token_limit=None):
        if type(enabled) is not bool or builder_identity == reviewer_identity:
            raise StateError('explicit activation and distinct identities required')
        self.delivery = json.loads(canonical(delivery)) if delivery is not None else None
        self.queue, self.enabled = queue, enabled
        self.contract_bytes, self.snapshot = contract_bytes, snapshot
        self.builder, self.reviewer = builder, reviewer
        self.request_for, self.sandbox_for = request_for, sandbox_for
        self.save_artifact, self.clock = save_artifact, clock
        self.save_test_evidence = save_test_evidence
        self.repair_edits_input_limit = repair_edits_input_limit
        self.repair_output_token_limit = repair_output_token_limit
        self.builder_identity, self.reviewer_identity = builder_identity, reviewer_identity
        if type(repair_rounds) is not int or repair_rounds not in (0, 1, 2) or (
                repair_rounds and (repair_builder is None or repair_reviewer is None)):
            raise StateError('at most two bounded repair rounds with trusted callbacks')
        self.repair_rounds = repair_rounds
        self.repair_builder, self.repair_reviewer = repair_builder, repair_reviewer
        self.save_repair_test_evidence = save_repair_test_evidence
        # Trusted one-shot redacted capture of failing check output, if configured.
        self.diagnostics = diagnostics

    def _with_acceptance_tests(self, spec):
        """Add contract-owned acceptance tests to the pinned tree; the builder cannot edit them."""
        tests = spec.get('acceptance_tests')
        if tests is None:
            return self.snapshot
        existing = {f.path for f in self.snapshot.files}
        allowed = set(spec.get('allowed_paths', []))
        retired = superseded_acceptance_tests(spec, existing)
        if type(tests) is not list or not 1 <= len(tests) <= 10:
            raise StateError('bounded acceptance tests required')
        extra = []
        for item in tests:
            path = item.get('path') if type(item) is dict else None
            if (type(item) is not dict or set(item) != {'path', 'content'}
                    or type(path) is not str or not path.startswith('tests/factory-acceptance/')
                    or '..' in path.split('/') or not path.endswith('.test.mjs')
                    or path in existing or path in allowed or type(item['content']) is not str
                    or not item['content'] or len(item['content'].encode('utf-8')) > 32768):
                raise StateError('acceptance test must be a new contract-owned path')
            existing.add(path)
            extra.append(RepositoryFile(path, item['content'].encode('utf-8'), False))
        kept = tuple(f for f in self.snapshot.files if f.path not in retired)
        return RepositorySnapshot(self.snapshot.repository, self.snapshot.commit, kept + tuple(extra))

    def _correction_finding(self, error, decision, files, protocol):
        """A finding for a fixable proposal slip, or None when the error must stop the run."""
        if not self.repair_rounds:
            return None
        if str(error) == SOURCE_MATCH_ERROR:
            return source_match_finding(decision, files)
        if str(error) == DELIVERY_ERROR:
            return delivery_finding(decision, files, protocol.turn.get('delivery'))
        return None

    async def _evaluate(self, task, protocol, decision, reviewer, save_evidence, state, prefix):
        """Candidate -> isolated tests -> review for one complete proposal."""
        state['phase'] = prefix + 'CANDIDATE'
        snapshot = self._with_acceptance_tests(json.loads(self.contract_bytes))
        with candidate_workspace(protocol, decision, repository_snapshot=snapshot) as candidate:
            request = self.request_for(candidate)
            delivery = protocol.turn.get('delivery')
            if delivery and list(request.command) != delivery['test_command']:
                raise StateError('test command differs from delivery contract')
            state['phase'] = prefix + 'TESTS'
            receipt = await self.sandbox_for(candidate).execute(request)
            observation = candidate.evaluate(request, receipt, now=self.clock())
            artifact = {'kind': 'development_attempt_v1', 'entry_id': task.entry_id,
                'proposal': decision, 'test_observation': observation,
                'test_request': asdict(request), 'test_receipt': asdict(receipt),
                'authoritative': False, 'release_authorized': False}
            if observation['status'] != 'TESTS_PASSED_REVIEW_REQUIRED' and self.diagnostics is not None:
                try:
                    found = self.diagnostics.take(request, receipt)
                    text = (found.stdout_excerpt + '\n' + found.stderr_excerpt).strip()
                    # Redacted, bounded and untrusted; evidence and repair input only.
                    artifact['test_output_tail'] = text[-1700:]
                    # Taken from the full output: the excerpts above drop the middle of a long run.
                    focused = getattr(found, 'failure_excerpt', '') or failure_excerpt(text)
                    if focused:
                        artifact['test_failure_excerpt'] = focused
                except Exception:
                    pass
            if save_evidence is not None:
                state['phase'] = prefix + 'TEST_EVIDENCE'
                # Persist before review can fail; this receipt is evidence only.
                raw = json.dumps(artifact, sort_keys=True,
                    default=lambda v: v.isoformat()).encode('utf-8')
                save_evidence(task.entry_id, raw)
            result = observation
            outcome = 'REJECTED'
            if observation['status'] == 'TESTS_PASSED_REVIEW_REQUIRED':
                state['phase'] = prefix + 'REVIEW'
                review = TaskReviewProtocol(protocol, decision, candidate, request, receipt,
                    builder_identity=self.builder_identity, reviewer_identity=self.reviewer_identity,
                    now=self.clock())
                review_decision = json.loads(canonical(await reviewer(review.turn)))
                result = review.validate_decision(review_decision, reviewer_identity=self.reviewer_identity)
                # Reject adapters that mutate the source while reviewing.
                candidate.evaluate(request, receipt, now=self.clock())
                artifact.update(review_packet=review.turn, review_decision=review_decision)
                outcome = 'TICK_COMPLETED' if result['status'] == 'REVIEW_ACCEPTED' else 'REJECTED'
        return artifact, result, outcome

    async def tick(self):
        if not self.enabled:
            return {'status': 'DISABLED'}
        task = self.queue.claim()  # Durable before any external work. Never reclaim.
        if task is None:
            return {'status': 'IDLE_OR_PAUSED'}
        state = {'phase': 'BINDING'}
        try:
            spec = json.loads(self.contract_bytes)
            source = {f.path: f.content for f in self.snapshot.files}
            files = {p: source[p].decode('utf-8') for p in spec['allowed_paths'] if p in source}
            missing = [p for p in spec['allowed_paths'] if p not in source]
            protocol = TaskImplementationProtocol(task, repository=self.snapshot.repository,
                target_commit=self.snapshot.commit, contract_bytes=self.contract_bytes,
                files=files, missing_paths=missing, delivery=self.delivery)
            state['phase'] = 'BUILDER'
            decision = json.loads(canonical(await self.builder(protocol.turn)))
            state['phase'] = 'PROPOSAL_VALIDATION'
            correction = None
            try:
                protocol.validate_decision(decision)
            except StateError as error:
                # An edit whose old text matches zero or several places, or a proposal that
                # leaves a required file unchanged, is a fixable slip, not a reason to stop:
                # one bounded correction turn names the edit or paths (never file contents).
                finding = self._correction_finding(error, decision, files, protocol)
                if finding is None:
                    raise
                correction = {'rejected_decision_digest': digest(canonical(decision)), 'finding': finding}
                state['phase'] = 'CORRECTION_BUILDER'
                turn = protocol.repair_turn(rejected_decision=decision, findings=[finding],
                                            round_number=1, rounds=self.repair_rounds,
                                            edits_input_limit=self.repair_edits_input_limit,
                                            output_token_limit=self.repair_output_token_limit)
                decision = json.loads(canonical(await self.repair_builder(turn)))
                state['phase'] = 'CORRECTION_PROPOSAL_VALIDATION'
                protocol.validate_decision(decision)
            if decision['type'] != 'apply_edits':
                result = {'status': 'NEEDS_INPUT', 'decision_type': decision['type']}
                outcome = 'STOPPED'
            else:
                artifact, result, outcome = await self._evaluate(
                    task, protocol, decision, self.reviewer, self.save_test_evidence, state, '')
                first, history, current = None, [], decision
                for round_number in range(1, self.repair_rounds + 1):
                    findings = None
                    if result.get('status') == 'REVIEW_REJECTED':
                        findings = artifact.get('review_decision', {}).get('findings')
                    elif result.get('status') in ('TESTS_FAILED', 'TIMED_OUT') and artifact.get('test_output_tail'):
                        findings = ['The required repository checks failed (%s, exit code %s). '
                            'Redacted output tail, untrusted:\n%s' % (result['status'],
                            artifact['test_receipt'].get('exit_code'), artifact['test_output_tail'])]
                        # The tail is often only the summary; name the failing tests and assertions too.
                        focused = artifact.get('test_failure_excerpt', '')
                        for start in range(0, len(focused), 1900):
                            findings.append('Failing tests and errors (part %d), untrusted:\n%s'
                                            % (start // 1900 + 1, focused[start:start + 1900]))
                    if not findings:
                        break
                    # Bounded repair: findings or failing checks go back; each round runs once.
                    prefix = 'REPAIR_' if round_number == 1 else 'REPAIR%d_' % round_number
                    state['phase'] = prefix + 'BUILDER'
                    turn = protocol.repair_turn(rejected_decision=current, findings=findings,
                                                round_number=round_number, rounds=self.repair_rounds,
                                                edits_input_limit=self.repair_edits_input_limit,
                                                output_token_limit=self.repair_output_token_limit)
                    repair = json.loads(canonical(await self.repair_builder(turn)))
                    state['phase'] = prefix + 'PROPOSAL_VALIDATION'
                    round_correction = None
                    try:
                        protocol.validate_decision(repair)
                    except StateError as error:
                        # Same fixable slips as the first proposal: at most one correction
                        # turn per round, carrying the round's findings plus the slip.
                        finding = self._correction_finding(error, repair, files, protocol)
                        if finding is None:
                            raise
                        round_correction = {'rejected_decision_digest': digest(canonical(repair)),
                                            'finding': finding}
                        state['phase'] = prefix + 'CORRECTION_BUILDER'
                        turn = protocol.repair_turn(rejected_decision=repair, findings=findings + [finding],
                                                    round_number=round_number, rounds=self.repair_rounds,
                                                    edits_input_limit=self.repair_edits_input_limit,
                                                    output_token_limit=self.repair_output_token_limit)
                        repair = json.loads(canonical(await self.repair_builder(turn)))
                        state['phase'] = prefix + 'CORRECTION_PROPOSAL_VALIDATION'
                        protocol.validate_decision(repair)
                    round_record = {'proposal': current, 'result': result,
                                    'review_decision': artifact.get('review_decision')}
                    first = first or round_record
                    history.append(round_record)
                    if repair['type'] != 'apply_edits':
                        artifact['repair'] = {'proposal': repair, 'first_round': first,
                                              'previous_rounds': history}
                        result = {'status': 'REPAIR_NEEDS_INPUT', 'decision_type': repair['type']}
                        outcome = 'STOPPED'
                        break
                    if round_number == 1:
                        reviewer, save = self.repair_reviewer, self.save_repair_test_evidence
                    else:
                        reviewer = lambda review_turn, n=round_number: self.repair_reviewer(review_turn, round=n)
                        save = (None if self.save_repair_test_evidence is None else
                                lambda entry, raw, n=round_number: self.save_repair_test_evidence(entry, raw, round=n))
                    artifact, result, outcome = await self._evaluate(
                        task, protocol, repair, reviewer, save, state, prefix)
                    artifact['repair_round'] = round_number
                    if round_correction is not None:
                        artifact['repair_correction'] = round_correction
                    artifact['first_round'] = first
                    if round_number > 1:
                        artifact['previous_rounds'] = history
                    current = repair
                if correction is not None:
                    artifact['correction'] = correction  # Evidence of the extra Builder turn.
                artifact['result'] = result
                state['phase'] = 'ARTIFACT'
                # Sink must persist exclusively; failure leaves an uncertain consumed attempt.
                raw = json.dumps(artifact, sort_keys=True, default=lambda v: v.isoformat()).encode('utf-8')
                self.save_artifact(task.entry_id, raw)
                result = {**result, 'artifact_digest': digest(raw)}
            result = {**result, 'authoritative': False, 'release_authorized': False}
        except Exception as error:
            phase = state['phase']
            outcome = 'NEEDS_RECONCILIATION'
            result = {'status': outcome, 'phase': phase, 'error_type': type(error).__name__}
            if isinstance(error, OpenAIProviderProtocolError):
                # Never persist exception text, provider bodies or credentials.
                result['failure_code'] = error.failure_code if error.failure_code in PROVIDER_FAILURE_CODES else 'protocol_failure'
            elif phase.endswith('PROPOSAL_VALIDATION') and isinstance(error, StateError):
                result['failure_code'] = TASK_VALIDATION_FAILURES.get(str(error), 'task_validation_failure')
            elif phase == 'BINDING' and isinstance(error, StateError):
                # Before any provider call: report the fixed Factory reason (no untrusted text).
                result['reason'] = str(error)[:160]
        self.queue.finish(task.entry_id, outcome, result)
        return {'entry_id': task.entry_id, 'status': outcome, 'result': result}
