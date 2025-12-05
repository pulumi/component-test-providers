"""Main entry point for the test-provider-2 component provider."""
from pulumi.provider.experimental import component_provider_host

from self_signed_cert import SelfSignedCertificate

if __name__ == "__main__":
    component_provider_host(name="test-provider-2", components=[SelfSignedCertificate])
