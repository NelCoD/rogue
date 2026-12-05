from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aligned import record_padding_ab as ab


class PairedRecordsTests(unittest.TestCase):
    def test_balanced_pairs_and_matching_topologies(self):
        plan = ab.paired_order(12)
        self.assertEqual(plan, ab.paired_order(12))
        for load in ab.scenarios.LOADS:
            first, second = [pair for pair in plan if pair['load'] == load]
            self.assertEqual(first['order'], list(reversed(second['order'])))
            self.assertEqual(set(first['order']), {'before', 'after'})
        args = ('image-id', Path('/unused'), '10.246', 'nonmatch')
        before = ab.topology(*ab.arm_settings('record-padding', 'before'), *args)
        after = ab.topology(*ab.arm_settings('record-padding', 'after'), *args)
        for role in ('client', 'server'):
            after['services'][role]['environment'].pop('OPENSSL_CONF')
            after['services'][role]['volumes'].remove(str(ab.RECORD_CONFIG) + ':/work/rogue-record-padding.cnf:ro')
        self.assertEqual(before, after)

    def test_peer_exchange_changes_only_one_file_in_both_roles(self):
        args = ('image-id', Path('/unused'), '10.246', 'nonmatch')
        before = ab.topology(*ab.arm_settings('peer-exchange', 'before'), *args)
        after = ab.topology(*ab.arm_settings('peer-exchange', 'after'), *args)
        self.assertEqual(ab.sha(ab.PREVIOUS_PEER), ab.PREVIOUS_PEER_SHA)
        for role in ('client', 'server'):
            volumes = before['services'][role]['volumes']
            volumes.remove(f'{ab.PREVIOUS_PEER}:/work/nat/peer.py:ro')
            volumes.append(f'{ab.CURRENT_PEER}:/work/nat/peer.py:ro')
            self.assertIn(f'{ab.RECORD_CONFIG}:/work/rogue-record-padding.cnf:ro', volumes)
        self.assertEqual(before, after)
