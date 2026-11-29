"""Offline IP evidence triage. Inputs are reported digests, not verified facts."""
import re

_FIELDS = {'source_sha256', 'external_sha256', 'permission'}


def assess(record):
    if not isinstance(record, dict) or set(record) - _FIELDS:
        raise ValueError('Only digest and permission metadata accepted')
    a, b = (record.get(k) for k in ('source_sha256', 'external_sha256'))
    valid = all(isinstance(x, str) and re.fullmatch(r'[0-9a-f]{64}', x) for x in (a, b))
    match = ('digest_match_reported' if a == b else 'digest_mismatch_reported') if valid else 'unverified'
    permission = record.get('permission', 'unknown')
    if permission not in ('unknown', 'documented', 'disputed'):
        permission = 'unknown'
    next_step = 'review_permission' if match == 'digest_match_reported' and permission != 'documented' else 'review_evidence'
    return {'match': match, 'next': next_step, 'can_authorize': False}
