"""Regression checks for the original-base revision; no Windows actions executed."""
import json
import unittest
from pathlib import Path
import networkx as nx
import build_full_graph as builder
import analyze_full as analyzer

class GraphChecks(unittest.TestCase):
    def setUp(self):
        self.graph = builder.build_graph()

    def test_original_ids_and_paths_retained(self):
        self.assertEqual(len(builder.NODES), 47)
        self.assertEqual(set(self.graph) - {id for id, attrs in builder.NODES},
                         {'N0_ADMIN', 'N0_SYSTEM', 'B_DSE'})
        self.assertEqual(len(analyzer.REPRESENTATIVE_PATHS), 10)
        for name, path in analyzer.REPRESENTATIVE_PATHS.items():
            with self.subTest(path=name):
                self.assertTrue(analyzer.path_is_valid(self.graph, path))
                self.assertEqual(len(path), len(set(path)))

    def test_terminal_controls(self):
        for node, attrs in self.graph.nodes(data=True):
            if attrs.get('kind') == 'fail':
                self.assertEqual(self.graph.out_degree(node), 0)
        self.assertFalse(analyzer.path_is_valid(self.graph,
            ['S0', 'A0a', 'N0_ADMIN', 'N1a', 'F_WDAC', 'N2']))

    def test_account_privilege_not_kernel_execution(self):
        self.assertFalse(self.graph.has_edge('N0', 'N1a'))
        self.assertFalse(self.graph.has_edge('N1j', 'N2'))
        self.assertTrue(self.graph.has_edge('N1j', 'N0_SYSTEM'))
        self.assertFalse(analyzer.path_is_valid(self.graph,
            ['S0','A0a','N0_ADMIN','N1h','F_DSE','N2','N3j','G2']))
        self.assertTrue(analyzer.path_is_valid(self.graph,
            ['S0','A0a','N0_ADMIN','N1h','F_DSE','N2','N3g','G1']))

    def test_invalid_sequences(self):
        for path in ([], ['S0'], ['missing'], ['S0', []], ['S0','A0a','N0','T1b','N0']):
            self.assertFalse(analyzer.path_is_valid(self.graph, path))
        with self.assertRaises(ValueError): analyzer.path_cost(self.graph, [])

    def test_original_path_costs(self):
        expected = {1:8.9,2:5.7,3:9.7,4:11.3,5:10.1,6:8.2,7:7.0,8:12.8,9:15.2,10:9.9}
        for index, path in enumerate(analyzer.REPRESENTATIVE_PATHS.values(), 1):
            self.assertEqual(analyzer.path_cost(self.graph, path), expected[index])

    def test_conditional_minima_match_exhaustive_search(self):
        for goal in analyzer.GOAL_IDS:
            path, cost = builder.best_path(self.graph, goal)
            feasible = [p for p in nx.all_simple_paths(self.graph, 'S0', goal)
                        if builder.inspect_path(self.graph, p, False) is not None]
            if not feasible:
                self.assertIsNone(path)
                self.assertIsNone(cost)
            else:
                self.assertEqual(cost, min(analyzer.path_cost(self.graph, p) for p in feasible))
                self.assertTrue(analyzer.path_is_valid(self.graph, path))

    def test_score_validation(self):
        for score in (True, -1, 11, float('nan'), float('inf'), '8.8'):
            with self.assertRaises(ValueError): builder.attacker_cost(score)

    def test_serialized_metadata_preserved(self):
        graph = analyzer.load_graph(analyzer.JSON_PATH)
        self.assertEqual(graph.edges['F_DSE', 'N2']['requires'],
                         self.graph.edges['F_DSE','N2']['requires'])
        self.assertEqual(graph.graph['lab_status'], 'NOT_EXECUTED')

if __name__ == '__main__': unittest.main()
