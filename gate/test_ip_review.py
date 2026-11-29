import unittest
from ip_review import assess

class IPReviewTests(unittest.TestCase):
    def test_match_is_not_infringement_or_authority(self):
        result = assess({'source_sha256': 'a'*64, 'external_sha256': 'a'*64, 'permission': 'unknown'})
        self.assertEqual(result['match'], 'digest_match_reported')
        self.assertEqual(result['next'], 'review_permission')
        self.assertFalse(result['can_authorize'])
    def test_missing_or_invalid_digest(self):
        self.assertEqual(assess({'source_sha256':'x'})['match'], 'unverified')
    def test_mismatch_is_not_proof_of_no_reuse(self):
        self.assertEqual(assess({'source_sha256':'a'*64,'external_sha256':'b'*64})['match'], 'digest_mismatch_reported')
    def test_claimed_permission_does_not_authorize(self):
        result = assess({'source_sha256':'a'*64,'external_sha256':'a'*64,'permission':'documented'})
        self.assertFalse(result['can_authorize'])
        self.assertEqual(result['next'], 'review_evidence')
    def test_rejects_unexpected_fields(self):
        with self.assertRaises(ValueError): assess({'private_content':'synthetic'})

if __name__ == '__main__': unittest.main()
