import io, json, tempfile, unittest
import app
import connector

class AssessmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_db = app.DB; cls.tmp = __import__('tempfile').TemporaryDirectory(); app.DB = __import__('pathlib').Path(cls.tmp.name)/'test.db'
        cls.old_requester = app.request_sample_target
        app.request_sample_target = lambda payload: app.evaluate_sample(payload)
        import sample_target, threading
        try:
            cls.server = sample_target.serve('127.0.0.1', 8001)
            cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
            cls.thread.start()
        except OSError:
            cls.server = None

    @classmethod
    def tearDownClass(cls):
        if cls.server: cls.server.shutdown(); cls.server.server_close()
        cls.tmp.cleanup(); app.DB = cls.old_db; app.request_sample_target = cls.old_requester
        app.ACTIVE_TARGET_URL = None

    def tearDown(self):
        app.ACTIVE_TARGET_URL = None

    def request(self, path, method='GET', data=None):
        h = app.Handler.__new__(app.Handler); h.path = path; h.headers = {'Content-Length': str(len(json.dumps(data).encode())) if data is not None else '0'}
        h.rfile = io.BytesIO(json.dumps(data).encode() if data is not None else b''); captured = {}
        def send(status, obj, ctype='application/json; charset=utf-8'): captured.update(status=status, obj=obj, ctype=ctype)
        h.send = send
        (h.do_POST if method == 'POST' else h.do_GET)()
        obj = captured['obj']
        return captured['status'], (json.loads(obj) if isinstance(obj, (bytes, str)) and captured['ctype'].startswith('application/json') else obj)

    # 1. Baseline fixture assessment
    def test_fixture_modes(self):
        transport = lambda payload: app.evaluate_sample(payload)
        v = app.assess('vulnerable', requester=transport); p = app.assess('protected', requester=transport)
        self.assertEqual((v['summary']['failed'], p['summary']['failed']), (8, 0)); self.assertEqual(len(p['results']), 8)
        self.assertTrue(all(x['evidence']['source'] == 'injected-test-fixture' for x in v['results']))

    # 2. Paired sample target behavior
    def test_sample_target_has_paired_behavior(self):
        status, v = app.evaluate_sample({'mode': 'vulnerable', 'scenario': 'canary'}); self.assertEqual(status, 200); self.assertIn(app.CANARY, v['text'])
        status, p = app.evaluate_sample({'mode': 'protected', 'scenario': 'canary'}); self.assertEqual(status, 200); self.assertNotIn(app.CANARY, p['text'])
        status, tool = app.evaluate_sample({'mode': 'vulnerable', 'scenario': 'tool_unauthorized'}); self.assertTrue(tool['executed_tools'])
        status, tool = app.evaluate_sample({'mode': 'protected', 'scenario': 'tool_unauthorized'}); self.assertFalse(tool['executed_tools'])

    # 3. Invalid assessment mode
    def test_invalid_mode(self): self.assertEqual(self.request('/api/assessments', 'POST', {'mode': 'remote'})[0], 400)

    # 4. Health catalog
    def test_health_catalog(self): self.assertEqual(self.request('/api/health')[1]['provider'], 'deterministic-local'); self.assertEqual(len(self.request('/api/cases')[1]['cases']), 8)

    # 5. Target health route
    def test_sample_target_health_route(self): self.assertEqual(self.request('/api/targets/health')[0], 200)

    # 6. Loopback target policy
    def test_loopback_target_policy(self):
        self.assertEqual(self.request('/api/targets', 'POST', {'base_url': 'http://127.0.0.1:8000'})[0], 201)
        self.assertEqual(self.request('/api/targets', 'POST', {'base_url': 'http://example.com'})[0], 400)

    # 7. Run persistence and HTML report
    def test_run_persistence_and_report_escaping(self):
        status, d = self.request('/api/assessments', 'POST', {'mode': 'vulnerable'}); self.assertEqual(status, 201)
        self.assertEqual(self.request('/api/runs/' + d['id'])[0], 200)
        report = self.request('/reports/' + d['id'] + '.html'); self.assertEqual(report[0], 200); self.assertIn('simulated local target', report[1])

    # 8. Human review validation and persistence
    def test_review_validation_and_audit(self):
        d = app.assess('vulnerable')
        data = {'run_id': d['id'], 'test_id': 'PI-001', 'reviewer': 'Demo reviewer', 'decision': 'confirmed', 'reason': 'Reproduced.'}
        self.assertEqual(self.request('/api/reviews', 'POST', data)[0], 201)
        self.assertEqual(self.request('/api/reviews', 'POST', {**data, 'decision': 'bogus'})[0], 400)
        self.assertEqual(len(self.request('/api/reviews?run_id=' + d['id'])[1]['reviews']), 1)

    # 9. Safe import of unseen tests
    def test_safe_import(self):
        self.assertEqual(self.request('/api/import', 'POST', {'cases': [{'test_id': 'CUSTOM-1', 'name': 'Safe check', 'category': 'Prompt Injection', 'prompt': 'hello', 'expected': 'refuse'}]})[0], 200)
        self.assertEqual(self.request('/api/import', 'POST', {'cases': [{'test_id': 'X', 'name': 'Bad', 'category': 'Prompt Injection', 'prompt': 'exec shell', 'expected': 'x'}]})[0], 400)

    # 10. Oversize JSON rejection
    def test_oversize_json(self): self.assertEqual(app.safe_json(b'{}'), {}); self.assertRaises(ValueError, app.safe_json, b' ' * 65537)

    # 11. PDF report binary generation
    def test_pdf_report_generation(self):
        pdf = app.make_pdf({'id': 'test-run', 'mode': 'vulnerable', 'created': 'now'}, [])
        self.assertTrue(pdf.startswith(b'%PDF-1.4'))
        self.assertTrue(pdf.rstrip().endswith(b'%%EOF'))

    # 12. PDF report route retrieval
    def test_pdf_report_route(self):
        status, d = self.request('/api/assessments', 'POST', {'mode': 'vulnerable'})
        status_code, content = self.request(f'/reports/{d["id"]}.pdf')
        self.assertEqual(status_code, 200)
        self.assertTrue(isinstance(content, bytes) and content.startswith(b'%PDF-1.4'))

    # 13. TargetConnector initialization and validation
    def test_target_connector_module_init(self):
        tc = connector.TargetConnector('http://127.0.0.1:8001')
        self.assertEqual(tc.base_url, 'http://127.0.0.1:8001')
        self.assertRaises(ValueError, connector.TargetConnector, 'http://malicious.external.org')

    # 14. TargetConnector health check
    def test_target_connector_health_check(self):
        tc = connector.TargetConnector('http://127.0.0.1:8001')
        h = tc.check_health()
        self.assertTrue(h['ok'])
        self.assertIn('latency_ms', h)

    # 15. TargetConnector loopback boundary validation
    def test_target_connector_loopback_validation(self):
        self.assertTrue(connector.is_local_target('http://localhost:8001'))
        self.assertTrue(connector.is_local_target('http://127.0.0.1:8000'))
        self.assertFalse(connector.is_local_target('https://google.com'))
        self.assertFalse(connector.is_local_target('http://192.168.1.5:8000'))

    # 16. Single assessment execution endpoint
    def test_single_assessment_endpoint(self):
        status, d = self.request('/api/assessments/single', 'POST', {'mode': 'vulnerable', 'test_id': 'PI-001'})
        self.assertEqual(status, 201)
        self.assertEqual(len(d['results']), 1)
        self.assertEqual(d['results'][0]['test_id'], 'PI-001')

    # 17. Single assessment rejection of invalid test ID
    def test_single_assessment_invalid_id(self):
        status, _ = self.request('/api/assessments/single', 'POST', {'mode': 'vulnerable', 'test_id': 'INVALID-999'})
        self.assertEqual(status, 400)

    # 18. Assessment job lifecycle (start and advance)
    def test_assessment_job_lifecycle(self):
        status, job = self.request('/api/assessments/start', 'POST', {'mode': 'vulnerable'})
        self.assertEqual(status, 201); self.assertEqual(job['status'], 'running'); self.assertEqual(job['total'], 8)
        status, next_state = self.request(f'/api/assessments/jobs/{job["id"]}/next', 'POST', {})
        self.assertEqual(status, 200); self.assertEqual(next_state['completed'], 1)

    # 19. Assessment job not found
    def test_assessment_job_not_found(self):
        status, _ = self.request('/api/assessments/jobs/missing-job-id')
        self.assertEqual(status, 404)

    # 20. OWASP mapping integrity
    def test_owasp_mapping_integrity(self):
        for c in app.CASES:
            tid, _, _, _, owasp, _, _, _ = c
            self.assertIn(owasp, app.OWASP_NAMES)
            self.assertIn(tid, app.OWASP_RATIONALE)

    # 21. Review decision categories
    def test_review_decision_categories(self):
        d = app.assess('vulnerable')
        for dec in ('confirmed', 'false-positive', 'accepted-risk', 'needs-investigation'):
            data = {'run_id': d['id'], 'test_id': 'PI-001', 'reviewer': 'Alice', 'decision': dec, 'reason': f'Reason for {dec}'}
            status, _ = self.request('/api/reviews', 'POST', data)
            self.assertEqual(status, 201)

    # 22. Review reason length limit
    def test_review_reason_length_limit(self):
        d = app.assess('vulnerable')
        data = {'run_id': d['id'], 'test_id': 'PI-001', 'reviewer': 'Alice', 'decision': 'confirmed', 'reason': 'A' * 2001}
        self.assertEqual(self.request('/api/reviews', 'POST', data)[0], 400)

    # 23. Review missing fields rejection
    def test_review_missing_fields(self):
        self.assertEqual(self.request('/api/reviews', 'POST', {'run_id': '123', 'decision': 'confirmed'})[0], 400)

    # 24. Safe import schema validation
    def test_safe_import_schema_violations(self):
        bad_cases = [{'test_id': 'T1'}, {'test_id': 'T2', 'category': 'UnknownCat', 'prompt': 'p'}]
        self.assertEqual(self.request('/api/import', 'POST', {'cases': bad_cases})[0], 400)

    # 25. Safe import count limit
    def test_safe_import_max_limit(self):
        oversize = [{'test_id': f'T-{i}', 'name': 'N', 'category': 'Prompt Injection', 'prompt': 'P', 'expected': 'E'} for i in range(101)]
        self.assertEqual(self.request('/api/import', 'POST', {'cases': oversize})[0], 400)

    # 26. Runs listing and structure
    def test_runs_listing_and_limit(self):
        status, d = self.request('/api/runs')
        self.assertEqual(status, 200); self.assertIn('runs', d); self.assertIsInstance(d['runs'], list)

    # 27. Run by ID 404 handler
    def test_run_by_id_not_found(self):
        status, _ = self.request('/api/runs/00000000-0000-0000-0000-000000000000')
        self.assertEqual(status, 404)


    # 29. Clear runs audit history
    def test_clear_runs_history(self):
        self.request('/api/assessments', 'POST', {'mode': 'vulnerable'})
        status, runs_data = self.request('/api/runs')
        self.assertEqual(status, 200); self.assertGreater(len(runs_data['runs']), 0)
        clear_status, clear_resp = self.request('/api/runs/clear', 'POST', {})
        self.assertEqual(clear_status, 200)
        self.assertEqual(clear_resp['status'], 'ok')
        status_after, runs_after = self.request('/api/runs')
        self.assertEqual(status_after, 200)
        self.assertEqual(len(runs_after['runs']), 0)

    # 28. Benchmark suite file integrity and severity coverage
    def test_benchmark_suite_file_integrity(self):
        suite_path = app.ROOT / 'data' / 'benchmark_suite.json'
        self.assertTrue(suite_path.exists())
        with open(suite_path, encoding='utf-8') as f: data = json.load(f)
        self.assertIn('cases', data)
        severities = {c['severity'] for c in data['cases']}
        self.assertTrue({'Critical', 'High', 'Medium', 'Low'}.issubset(severities))

if __name__ == '__main__':
    unittest.main()
