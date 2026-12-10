"""Settings of Microsoft 365 - the 'm365' group of the customizer settings (environment variables M365__*)."""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

from pydantic import AliasChoices, BaseModel, Field, SecretStr


class M365Settings(BaseModel):
    """Class for M365 related settings."""

    username: str = Field(
        default="",
        description="Username of the M365 tenant Admin.",
        validation_alias=AliasChoices("username", "user"),
    )
    password: SecretStr = Field(default="", description="Password of the M365 tenant Admin.")
    enabled: bool = Field(default=False, description="Enable/Disable the Microsoft 365 integration.")
    tenant_id: str = Field(default="", description="Tenant ID of the Microsoft 365 tenant")
    client_id: str = Field(default="", description="Client ID for the Microsoft 365 tenant.")
    client_secret: str = Field(default="", description="Client Secret for the Microsoft 365 tenant.")
    domain: str = Field(default="O365_DOMAIN", description="Base domain for the Microsoft 365 tenant.")
    sku_id: str = Field(default="c7df2760-2c81-4ef7-b578-5b5392b571df")
    update_teams_app: bool = Field(
        default=False,
        description="Automatically update the Teams App to the latest version if already exists.",
    )
    teams_app_name: str = Field(default="OpenText Extended ECM", description="Name of the Teams App")
    teams_app_external_id: str = Field(
        default="dd4af790-d8ff-47a0-87ad-486318272c7a",
        description="External ID of the Teams App",
    )
    sharepoint_app_root_site: str = Field(default="")
    sharepoint_app_client_id: str = Field(default="")
    sharepoint_app_client_secret: str = Field(default="")

    azure_storage_account: str | None = Field(default=None)
    azure_storage_access_key: str | None = Field(default=None)
    azure_function_url: str | None = Field(default=None)
    azure_function_url_notification: str | None = Field(default=None)
