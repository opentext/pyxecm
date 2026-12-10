"""Settings of SAP S/4HANA - the 'sap' group of the customizer settings (environment variables SAP__*)."""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

from pydantic import BaseModel, Field, HttpUrl, SecretStr


class SAPSettings(BaseModel):
    """Class for SAP related settings."""

    enabled: bool = Field(default=False, description="Enable/Disable the SAP integration")
    username: str = Field(default="", description="Username of the SAP user (used for RFC and OData calls)")
    password: SecretStr = Field(default=SecretStr(""), description="Password of the SAP user")
    base_url: HttpUrl | None = Field(
        default=None,
        description="Base URL of the SAP system for OData REST API calls, e.g. 'https://s4.example.com:44300'",
    )
    verify_ssl: bool = Field(
        default=True,
        description="Verify the TLS certificate of the SAP system for OData calls",
    )
    ca_bundle: str = Field(
        default="",
        description=(
            "Path to a PEM file with the CA certificates the TLS certificate of the SAP system is verified "
            "against, e.g. the internal CA of the customer (mounted from a ConfigMap or secret). Only used for "
            "the SAP system - unlike REQUESTS_CA_BUNDLE. If set, the certificate is always verified "
            "(verify_ssl is ignored). Empty = the default CA bundle (certifi)."
        ),
    )
    client: str = Field(default="100", description="SAP client ('Mandant'), used for RFC and OData")
    lang: str = Field(default="EN", description="Logon language as two-character ISO code, used for RFC and OData")

    system_id: str = Field(
        default="",
        description=(
            "SAP system ID, e.g. 'TE1'. Used for the RFC logon and - by convention - as the name of the "
            "OTCS external system of this SAP system"
        ),
    )
    system_number: str = Field(default="00", description="SAP system number (RFC only)")
    ashost: str = Field(
        default="",
        description="Hostname of the application server for direct application server logon (RFC only)",
    )
    mshost: str = Field(
        default="",
        description="Hostname of the message server for logon with load balancing (RFC only)",
    )
    msport: str = Field(default="3601", description="Port of the message server (RFC only)")
    group: str = Field(default="PUBLIC", description="Logon group for logon with load balancing (RFC only)")
    destination: str = Field(default="", description="RFC destination (RFC only)")
    trace: str = Field(default="3", description="RFC trace level: 0=off, 1=brief, 2=verbose, 3=detailed, 4=full")

    saml_idp_private_key_file: str = Field(
        default="",
        description=(
            "Path to the PEM-encoded, unencrypted RSA private key (at least 2048 bits) of pyxecm's "
            "SAML 2.0 identity provider. It signs the SAML assertions for principal propagation into "
            "SAP (SAP.get_saml_assertion()). Whoever holds it can get an SAP access token for every "
            "user the SAP-side NameID mapping reaches - mount it from a secret store. Created once per "
            "deployment (see docs/pyxecm-customizer/sap-authentication.md). Requires the 'saml' extra. "
            "Empty = principal propagation disabled."
        ),
    )
    saml_idp_certificate_file: str = Field(
        default="",
        description=(
            "Path to the PEM-encoded X.509 certificate of saml_idp_private_key_file. The SAP "
            "administrator imports it in transaction SAML2 as the signing certificate of the trusted "
            "identity provider. Checked against the private key and its expiry date at startup."
        ),
    )
    saml_issuer: str = Field(
        default="",
        description=(
            "Entity ID (provider name) of pyxecm's SAML 2.0 identity provider, as registered in "
            "transaction SAML2, e.g. 'pyxecm-idp'. Required for principal propagation."
        ),
    )
    saml_audience: str = Field(
        default="",
        description=(
            "Provider name of the SAP system's local SAML 2.0 provider (transaction SAML2, 'Local "
            "Provider' tab), e.g. 'S4HCLNT100'. Required for principal propagation."
        ),
    )
    saml_recipient: str = Field(
        default="",
        description=(
            "Recipient of the SAML assertions: the URL of the OAuth 2.0 token endpoint as SAP sees it, e.g. "
            "'https://s4.internal.example.com:44300/sap/bc/sec/oauth2/token?sap-client=100'. Only needed if "
            "pyxecm reaches SAP via a reverse proxy (e.g. SAP Web Dispatcher) under a different URL. "
            "Empty = the token endpoint of base_url."
        ),
    )
    saml_nameid_format: str = Field(
        default="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        description=(
            "NameID format of the SAML assertions - must match the identity federation of pyxecm's "
            "trusted provider in transaction SAML2. Default: e-mail address (the SAP user is found by "
            "the e-mail address of the user)."
        ),
    )
    oauth_client_id: str = Field(
        default="",
        description=(
            "OAuth 2.0 client ID for principal propagation, registered in transaction SOAUTH2 - the user "
            "name of the SU01 system user that represents pyxecm (see SAP.get_oauth_access_token())."
        ),
    )
    oauth_client_secret: SecretStr = Field(
        default=SecretStr(""),
        description=(
            "Password of the SU01 system user of oauth_client_id (SOAUTH2 client authentication "
            "'Password'). It authenticates pyxecm as application - it is not an end user's password."
        ),
    )
    oauth_scope: str = Field(
        default="",
        description=(
            "Space-separated SAP OAuth 2.0 scope IDs requested for the access tokens, e.g. "
            "'ZAPI_MAINTENANCEORDER_0002 OV4:API_PURCHASEORDER_2' - one per OData service that is "
            "called with the token. Empty = the scopes of all services in SAP_ODATA_SERVICES "
            "(see get_oauth_scope()). SAP grants the requested scopes that the OAuth client (SOAUTH2) "
            "and the user (S_SCOPE) are authorized for, so one list fits all users - set it only if "
            "the scope IDs of the SAP system differ from the ones in SAP_ODATA_SERVICES."
        ),
    )
