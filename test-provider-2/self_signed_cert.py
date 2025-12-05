"""Self-signed certificate component resource."""
from typing import Optional, TypedDict

import pulumi
import pulumi_tls as tls


class SelfSignedCertSubject(TypedDict, total=False):
    """The subject for which a certificate is being requested."""

    common_name: Optional[str]
    """Distinguished name: CN"""

    country: Optional[str]
    """Distinguished name: C"""

    locality: Optional[str]
    """Distinguished name: L"""

    organization: Optional[str]
    """Distinguished name: O"""

    organizational_unit: Optional[str]
    """Distinguished name: OU"""

    postal_code: Optional[str]
    """Distinguished name: PC"""

    province: Optional[str]
    """Distinguished name: ST"""

    serial_number: Optional[str]
    """Distinguished name: SERIALNUMBER"""

    street_addresses: Optional[list[str]]
    """Distinguished name: STREET"""


class _SelfSignedCertificateArgsRequired(TypedDict):
    """Required arguments for the SelfSignedCertificate component."""

    subject: SelfSignedCertSubject
    """The subject for which a certificate is being requested."""

    validity_period_hours: int
    """Number of hours, after initial issuing, that the certificate will remain valid for."""

    local_validity_period_hours: int
    """Number of hours, after initial issuing, that the local certificate will remain valid for."""


class SelfSignedCertificateArgs(_SelfSignedCertificateArgsRequired, total=False):
    """Arguments for the SelfSignedCertificate component."""

    dns_name: Optional[str]
    """The DNS name for which a certificate is being requested."""

    ip_address: Optional[str]
    """The IP address for which a certificate is being requested."""

    algorithm: str
    """Name of the algorithm to use when generating the private key (default: RSA)."""

    rsa_bits: int
    """When algorithm is RSA, the size of the generated RSA key in bits (default: 2048)."""

    ecdsa_curve: str
    """When algorithm is ECDSA, the name of the elliptic curve to use (default: P224)."""

    allowed_uses: Optional[list[str]]
    """List of key usages allowed for the issued certificate."""


class SelfSignedCertificate(pulumi.ComponentResource):
    """A component resource that creates a self-signed certificate."""

    pem: pulumi.Output[str]
    """The PEM of the self-signed cert."""

    private_key: pulumi.Output[str]
    """The private key of the self-signed cert."""

    ca_cert: pulumi.Output[str]
    """The CA certificate."""

    def __init__(
        self,
        name: str,
        args: SelfSignedCertificateArgs,
        opts: Optional[pulumi.ResourceOptions] = None,
    ):
        super().__init__("test-provider-2:index:SelfSignedCertificate", name, {}, opts)

        # Extract args with defaults
        dns_name = args.get("dns_name")
        ip_address = args.get("ip_address")
        algorithm = args.get("algorithm", "RSA")
        rsa_bits = args.get("rsa_bits", 2048)
        ecdsa_curve = args.get("ecdsa_curve", "P224")
        allowed_uses = args.get("allowed_uses", ["key_encipherment", "digital_signature"])

        if not dns_name and not ip_address:
            raise ValueError(
                "At least one of `dns_name` or `ip_address` must be provided as an input."
            )

        # Create a CA private key
        ca_key = tls.PrivateKey(
            f"{name}-ca",
            algorithm=algorithm,
            ecdsa_curve=ecdsa_curve,
            rsa_bits=rsa_bits,
            opts=pulumi.ResourceOptions(parent=self),
        )

        # Create a CA certificate
        ca_cert = tls.SelfSignedCert(
            f"{name}-ca",
            private_key_pem=ca_key.private_key_pem,
            is_ca_certificate=True,
            validity_period_hours=args["validity_period_hours"],
            subject=tls.SelfSignedCertSubjectArgs(**args["subject"]),
            allowed_uses=allowed_uses,
            opts=pulumi.ResourceOptions(parent=ca_key),
        )

        # Create a certificate private key
        key = tls.PrivateKey(
            f"{name}-privateKey",
            algorithm=algorithm,
            ecdsa_curve=ecdsa_curve,
            rsa_bits=rsa_bits,
            opts=pulumi.ResourceOptions(parent=ca_key),
        )

        # Create a certificate request
        cert_request = tls.CertRequest(
            "certRequest",
            private_key_pem=key.private_key_pem,
            dns_names=[dns_name] if dns_name else [],
            ip_addresses=[ip_address] if ip_address else [],
            subject=tls.CertRequestSubjectArgs(
                **{**args["subject"], "common_name": dns_name}
            ),
            opts=pulumi.ResourceOptions(parent=key),
        )

        # Create a locally signed certificate
        cert = tls.LocallySignedCert(
            "cert",
            cert_request_pem=cert_request.cert_request_pem,
            ca_private_key_pem=ca_key.private_key_pem,
            ca_cert_pem=ca_cert.cert_pem,
            validity_period_hours=args["local_validity_period_hours"],
            allowed_uses=allowed_uses,
            opts=pulumi.ResourceOptions(parent=cert_request),
        )

        self.pem = cert.cert_pem
        self.private_key = key.private_key_pem
        self.ca_cert = cert.ca_cert_pem

        self.register_outputs(
            {
                "pem": self.pem,
                "privateKey": self.private_key,
                "caCert": self.ca_cert,
            }
        )
