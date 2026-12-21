import hashlib
import json

import pytest
from types import SimpleNamespace

OWNER = b'\x11' * 20
URL = 'https://example.org/license-dossier.txt'
MANIFEST_URL = 'https://example.org/dependencies.txt'
POLICY = 'Distribute the application under MIT and include all required notices.'
MANIFEST = b'sample-lib 1.0\n'
DOSSIER = ('project license: MIT\ndistribution: source and binaries\n'
           'dependency: sample-lib 1.0\nlicense: MIT\ntext: permission to use, copy, modify, merge, publish, distribute, sublicense, and sell copies.').encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def contract(direct_vm, direct_deploy):
    direct_vm.sender = OWNER
    return direct_deploy('contracts/license_compatibility_gate.py')


def setup_review(vm, answer, monkeypatch):
    from genlayer import gl
    vm.clear_mocks()
    docs = {MANIFEST_URL: MANIFEST, URL: DOSSIER}
    monkeypatch.setattr(gl.nondet.web, 'get', lambda url: SimpleNamespace(status=200, body=docs[url]))
    vm.mock_llm('Assess whether the dependency license dossier', json.dumps(answer))


def register(contract, study_id='release-1', url=URL, digest=None, manifest_url=MANIFEST_URL, manifest_digest=None):
    contract.register_audit(study_id, 'SampleApp', POLICY, manifest_url,
                            manifest_digest or sha(MANIFEST), url, digest or sha(DOSSIER))


def test_review_records_only_consensus_category(contract, direct_vm, monkeypatch):
    register(contract)
    setup_review(direct_vm, {'status': 'compatible', 'finding': 'Both stated licenses allow distribution.'}, monkeypatch)
    assert contract.review('release-1') == 'compatible'
    record = contract.get_audit(OWNER, 'release-1')
    assert record['reviewed'] is True
    assert record['finding'] == 'Consensus assessment: compatible'
    assert 'Both stated licenses' not in record['finding']
    assert contract.may_release(OWNER, 'release-1') is True


def test_invalid_registration_and_replay_are_rejected(contract, direct_vm, monkeypatch):
    with direct_vm.expect_revert('public HTTPS'):
        register(contract, url='http://example.org/dossier')
    with direct_vm.expect_revert('64 hexadecimal'):
        contract.register_audit('bad-hash', 'SampleApp', POLICY, MANIFEST_URL, sha(MANIFEST), URL, 'bad')
    register(contract)
    with direct_vm.expect_revert('already exists'):
        register(contract)
    setup_review(direct_vm, {'status': 'unclear', 'finding': 'No dossier was supplied.'}, monkeypatch)
    contract.review('release-1')
    assert contract.may_release(OWNER, 'release-1') is False
    with direct_vm.expect_revert('already reviewed'):
        contract.review('release-1')


def test_hash_mismatch_does_not_settle(contract, direct_vm, monkeypatch):
    register(contract, digest='0' * 64)
    setup_review(direct_vm, {'status': 'compatible', 'finding': 'This should not be reached.'}, monkeypatch)
    with direct_vm.expect_revert('committed SHA-256'):
        contract.review('release-1')
    assert contract.get_audit(OWNER, 'release-1')['reviewed'] is False


def test_manifest_hash_mismatch_does_not_settle(contract, direct_vm, monkeypatch):
    register(contract, manifest_digest='0' * 64)
    setup_review(direct_vm, {'status': 'compatible', 'finding': 'Should not run.'}, monkeypatch)
    with direct_vm.expect_revert('committed SHA-256'):
        contract.review('release-1')
    assert contract.get_audit(OWNER, 'release-1')['reviewed'] is False


@pytest.mark.parametrize('answer', [None, [], {'status': 'approved', 'finding': 'yes'},
                                    {'status': 'compatible'},
                                    {'status': 'incompatible', 'finding': ''}])
def test_bad_model_output_does_not_settle(contract, direct_vm, answer, monkeypatch):
    register(contract)
    setup_review(direct_vm, answer, monkeypatch)
    with direct_vm.expect_revert('LLM_ERROR'):
        contract.review('release-1')
    assert contract.get_audit(OWNER, 'release-1')['reviewed'] is False


def test_validator_repeats_assessment_and_rejects_changed_decision(contract, direct_vm, monkeypatch):
    from genlayer import gl
    register(contract)
    setup_review(direct_vm, {'status': 'compatible', 'finding': 'Allowed.'}, monkeypatch)
    contract.review('release-1')
    _, validator, leader_result = direct_vm._captured_validators[-1]
    assert validator(gl.vm.Return(leader_result))
    changed = dict(leader_result)
    changed['status'] = 'incompatible'
    assert not validator(gl.vm.Return(changed))
    assert not validator(None)


def test_owner_scoped_ids_and_review_authorization(contract, direct_vm, monkeypatch):
    register(contract)
    outsider = b'\x22' * 20
    direct_vm.sender = outsider
    with direct_vm.expect_revert('Unknown audit'):
        contract.review('release-1')
    with direct_vm.expect_revert('Unknown audit'):
        contract.get_audit(outsider, 'release-1')
    register(contract)  # same display id is independent for a different owner
    setup_review(direct_vm, {'status': 'unclear', 'finding': 'Not enough evidence.'}, monkeypatch)
    assert contract.review('release-1') == 'unclear'
    assert contract.get_audit(OWNER, 'release-1')['reviewed'] is False
    assert contract.get_audit(outsider, 'release-1')['reviewed'] is True

