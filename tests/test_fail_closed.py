import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from gateway.main import create_app
from tests.test_gateway import make_settings

class FailClosedTests(unittest.TestCase):
    def test_rate_dependency_failure(self):
        s=make_settings()
        app=create_app(s)
        with TestClient(app) as c:
            login=c.post("/v1/auth/token",json={"username":"user","password":s.user_password})
            token=login.json()["access_token"]
            with patch.object(app.state.bucket,"take",side_effect=RuntimeError("private details")):
                r=c.post("/v1/chat",headers={"Authorization":"Bearer "+token},json={"prompt":"hello"})
            self.assertEqual(r.status_code,503)
            self.assertNotIn("private details",r.text)
    def test_audit_write_failure_withholds_response(self):
        s=make_settings()
        app=create_app(s)
        with TestClient(app) as c:
            login=c.post("/v1/auth/token",json={"username":"user","password":s.user_password})
            token=login.json()["access_token"]
            with patch.object(app.state.audit,"write",side_effect=RuntimeError("private details")):
                r=c.post("/v1/chat",headers={"Authorization":"Bearer "+token},json={"prompt":"What are office hours?"})
            self.assertEqual(r.status_code,503)
            self.assertNotIn("09:00",r.text)
            self.assertNotIn("private details",r.text)
    def test_model_failure_withholds_details(self):
        class BadModel:
            def generate(self,*a):
                raise RuntimeError("upstream confidential detail")
        s=make_settings()
        with TestClient(create_app(s,model=BadModel())) as c:
            login=c.post("/v1/auth/token",json={"username":"user","password":s.user_password})
            token=login.json()["access_token"]
            r=c.post("/v1/chat",headers={"Authorization":"Bearer "+token},json={"prompt":"hello"})
            self.assertEqual(r.status_code,503)
            self.assertNotIn("upstream confidential detail",r.text)
