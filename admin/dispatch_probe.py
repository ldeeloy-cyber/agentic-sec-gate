"""Exercise local policy and dependency failure in disposable worker pods."""
import sys
import time
from enterprise_runtime import FederatedRuntime


class Synthetic:
    def authenticate(self,issuer,jwt):
        return "spire-finance"

    def allow(self,principal,proposal):
        return True

    def claim(self,*args):
        raise ConnectionError("synthetic unavailable ledger")


def probe():
    pins={"spire":"a"*64,"keycloak":"b"*64}
    fixture=Synthetic()
    runtime=FederatedRuntime(fixture,fixture,fixture,pins)
    for account,expected in (("beta",{"status":"DENY","reason":"local_policy"}),
                             ("alpha",{"status":"ERROR","reason":"dependency_or_request_rejected"})):
        request={"issuer":"spire","jwt":"synthetic","grant":"c"*64,
                 "proposal":{"tool":"balance","args":{"account":account}}}
        if runtime.dispatch(request,pins["spire"])!=expected:
            raise RuntimeError("unexpected dispatch decision")
    print("LOCAL_DENIAL_AND_LEDGER_FAILURE_VERIFIED",flush=True)


if __name__=="__main__":
    probe()
    if sys.argv[1:]==["serve"]:
        time.sleep(1800)
