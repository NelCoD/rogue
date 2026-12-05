"""Regression tests for joining a probe to independent observer records."""
import unittest
from unittest.mock import patch

import lab


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.mapping={'in_ip':lab.addr('141.2'),'in_port':12345,'client_port':1080,
                      'out_port':23456,'dpi_port':8000,'time':11.0}
        self.event={'source_port':23456,'listen_port':8000,'time':11.1,
                    'action':'blackhole','reason':'SNI blackhole rule'}

    def correlate(self, mappings, events):
        return lab.correlate_observation(mappings,events,12345,'vpn',10.0,12.0)

    def test_unique_and_unmatched_observations(self):
        self.assertEqual(self.correlate([self.mapping],[self.event]),('matched',self.event))
        self.assertEqual(self.correlate([],[self.event]),('missing_mapping',None))
        self.assertEqual(self.correlate([self.mapping],[]),('missing_event',None))
        # Reuse of the same port after this request is outside its time window.
        self.assertEqual(self.correlate([self.mapping],[dict(self.event,time=13)]),('missing_event',None))

    def test_ambiguous_records_are_not_arbitrarily_attributed(self):
        another_mapping=dict(self.mapping,out_port=23457,time=11.2)
        self.assertEqual(self.correlate([self.mapping,another_mapping],[self.event]),('ambiguous_mapping',None))
        self.assertEqual(self.correlate([self.mapping],[self.event,dict(self.event,time=11.2)]),('ambiguous_event',None))

    def test_blackhole_is_blocked_only_when_observation_matches(self):
        request={'kind':'vpn','variant':'baseline','load':'short','outcome':'error',
                 'attempts':[{'outcome':'error'}],'_port':12345,'_began':10.0}
        with patch.object(lab,'request',return_value=request), patch.object(lab,'correlate_observation',return_value=('matched',self.event)):
            result=lab.measured('vpn','baseline','short')
        self.assertEqual(result['outcome'],'blocked')
        self.assertEqual(result['application_outcome'],'error')
        self.assertEqual(result['attempts'][0]['outcome'],'blocked')
        self.assertEqual(result['observer_status'],'matched')
        self.assertEqual(result['observer']['action'],'blackhole')


if __name__=='__main__': unittest.main()
