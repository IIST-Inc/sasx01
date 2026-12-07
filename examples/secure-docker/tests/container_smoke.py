"""Opt-in live Docker test, including a real captured-library hostile-host demonstration.

Run only against the dedicated ankhor-poc-smoke Compose project. The hardware is
simulated; WebAuthn assertions use real crypto from a synthetic test authenticator.
"""
import json
from pathlib import Path
import subprocess
import time
import httpx
from test_gateway import Authenticator

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-p", "ankhor-poc-smoke", "-f", "compose.simulator.yaml"]

def command(args):
    return subprocess.run(args, cwd=ROOT, capture_output=True, check=True).stdout

def main():
    origin = "http://localhost:8080"
    with httpx.Client(base_url=origin, headers={"Origin": origin}, timeout=20, trust_env=False) as client:
        for attempt in range(30):
            try:
                if client.get("/").status_code == 200: break
            except httpx.TransportError: pass
            time.sleep(1)
        else: raise RuntimeError("Gateway did not become ready")
        assert client.post("/api/compute", json={"value": 3}).status_code == 401
        auth = Authenticator()
        begin = client.post("/auth/register/begin", json={"enrollment_token": (ROOT / ".demo/runtime/enrollment-token.txt").read_text()}).json()
        response = auth.response(begin, kind="register", counter=0, origin=origin, rp="localhost")
        registered = client.post("/auth/register/complete", json={"transaction": begin["transaction"], "credential": response})
        assert registered.status_code == 200, registered.text
        begin = client.post("/auth/authenticate/begin", json={}).json()
        response = auth.response(begin, origin=origin, rp="localhost")
        login = client.post("/auth/authenticate/complete", json={"transaction": begin["transaction"], "credential": response})
        assert login.status_code == 200, login.text
        result = client.post("/api/compute", json={"value": 3})
        assert result.status_code == 200 and result.json() == {"result": 16.0}, result.text
        capture_code = "from pathlib import Path; import sys; from ankhor_secure.sdk import WorkloadClient; sys.stdout.buffer.write(WorkloadClient('http://agent:8091',Path('/run/secrets/agent-token').read_text().strip()).payload())"
        captured = command(COMPOSE + ["exec", "-T", "workload", "python", "-c", capture_code])
        assert captured[:4] == b"\x7fELF"
        target = ROOT / "work/captured-workload.so"
        target.write_bytes(captured)
        command(COMPOSE + ["stop", "agent"])
        try:
            denied = client.post("/api/compute", json={"value": 3})
            assert denied.status_code == 503
            independent = "import ctypes; lib=ctypes.CDLL('/captured.so'); lib.ankhor_compute.argtypes=[ctypes.c_double]; lib.ankhor_compute.restype=ctypes.c_double; print(lib.ankhor_compute(3.0))"
            output = command(["docker", "run", "--rm", "--network", "none", "--mount", f"type=bind,source={target},target=/captured.so,readonly", "ankhor-runtime:0.1.0", "python", "-c", independent])
            assert output.strip() == b"16.0"
        finally:
            command(COMPOSE + ["start", "agent"])
        report = {"container_workload_result": 16.0, "webauthn_test_authenticator_login": True,
                  "unauthenticated_request_denied": True, "fresh_call_denied_when_agent_stopped": True,
                  "captured_library_runs_without_agent_or_key": True,
                  "hardware_tested": False, "physical_fido2_tested": False, "confidential_execution": False}
        (ROOT / "work/container-smoke.json").write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2))

if __name__ == "__main__": main()
