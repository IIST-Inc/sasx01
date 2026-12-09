"""Small workload SDK. A fresh agent check occurs for each protected call."""
import ctypes
import _ctypes
import os
import httpx
from .builder import MAX_PAYLOAD


class WorkloadClient:
    def __init__(self, agent_url, token):
        self.agent_url, self.token = agent_url.rstrip("/"), token

    def payload(self, ticket=None):
        # HTTP is for the private local/container network; it does not resist root.
        with httpx.stream("POST", self.agent_url + "/v1/payload", headers={"Authorization": "Bearer " + self.token}, timeout=10, trust_env=False) as response:
            response.raise_for_status()
            data = bytearray()
            for chunk in response.iter_bytes():
                data.extend(chunk)
                if len(data) > MAX_PAYLOAD:
                    raise ValueError("Agent payload too large")
            return bytes(data)

    def compute(self, value, ticket=None):
        if not hasattr(os, "memfd_create"):
            raise RuntimeError("Native workload requires Linux memfd_create")
        payload = self.payload(ticket)
        fd = os.memfd_create("ankhor-workload", os.MFD_CLOEXEC)
        library = None
        try:
            with os.fdopen(os.dup(fd), "wb") as stream:
                stream.write(payload)
            library = ctypes.CDLL(f"/proc/self/fd/{fd}")
            function = library.ankhor_compute
            function.argtypes = [ctypes.c_double]
            function.restype = ctypes.c_double
            return function(float(value))
        finally:
            if library is not None:
                _ctypes.dlclose(library._handle)
            os.close(fd)
        # Memory copies may remain: no claim of erasure or root secrecy.


class HardwareWorkloadClient(WorkloadClient):
    def payload(self, ticket=None):
        if not ticket: raise PermissionError("BYO password plus FIDO2 authorization required")
        with httpx.Client(timeout=130,trust_env=False) as client:
            response=client.post(self.agent_url+"/v1/payload",json={"ticket":ticket},headers={"Authorization":"Bearer "+self.token})
            response.raise_for_status()
            if len(response.content)>MAX_PAYLOAD: raise ValueError("Payload too large")
            return response.content
