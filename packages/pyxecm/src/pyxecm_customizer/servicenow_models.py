"""Pydantic models for the ServiceNow Table API used by the ServiceNow class (see servicenow.py).

The module contains:
* Query models (e.g. ServiceNowKnowledgeArticleQueryModel) - the criteria, fields and limit of the list methods
  ServiceNow.get_<objects>() / iter_<objects>(); the criteria become a ServiceNow encoded query (sysparm_query).
* Response models (e.g. ServiceNowKnowledgeArticleResponseModel) - typed results of the read methods.

Class hierarchy - the subclasses mostly declare fields, the behavior comes from the base classes:

    ServiceNowResponseModel           parse table records, keep unmodelled fields, str() = compact JSON
    └── *ResponseModel                results of ServiceNow.get_*() / iter_*()
    ServiceNowQueryModel              to_params() = sysparm_query, sysparm_fields and paging of a list request
    └── *QueryModel                   criteria of ServiceNow.get_*s() / iter_*s()

The Table API returns every value as a string: "" for an empty value, "true" / "false" for booleans,
"2024-02-28 21:37:47" for date-times (UTC) and the sys_id for a reference (the list methods request
sysparm_exclude_reference_link). The response models read them as None, bool, datetime and str. The display name of
a reference is read in the same request through a dot-walked field, e.g. "account.name" (attribute account_name).

ServiceNow field names are snake case already, so most attributes have the field name. Explicit aliases are used
where the name would be unclear: OpenText's custom fields ("u_official_product_name" -> official_product_name) and
dot-walked fields ("account.name" -> account_name). Both names can be used to initialize the models; serialization
uses the ServiceNow names. Fields that are not modelled are kept as they are (ServiceNowResponseModel.get_field()).
"""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Annotated, ClassVar

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, StringConstraints, model_validator

# ---------------------------------------------------------------------------
# Names, values and conditions
# ---------------------------------------------------------------------------

# A table or field name ("sn_customerservice_case", "u_product_line"):
SERVICENOW_NAME_PATTERN = r"[a-z][a-z0-9_]*"
# A field of sysparm_fields - also dot-walked through references ("account.name"):
SERVICENOW_FIELD_PATTERN = SERVICENOW_NAME_PATTERN + r"(\." + SERVICENOW_NAME_PATTERN + ")*"
# A sys_id - 32 hex characters:
SERVICENOW_SYS_ID_PATTERN = r"[0-9a-f]{32}"

ServiceNowName = Annotated[str, StringConstraints(pattern="^" + SERVICENOW_NAME_PATTERN + "$")]
ServiceNowField = Annotated[str, StringConstraints(pattern="^" + SERVICENOW_FIELD_PATTERN + "$")]
ServiceNowSysId = Annotated[str, StringConstraints(pattern="^" + SERVICENOW_SYS_ID_PATTERN + "$")]


def _check_value(value: object) -> str:
    """Return a value of an encoded query - rejecting characters that would change the query.

    Encoded queries have no escaping: "^" separates conditions, "," the values of IN, and a line break ends the
    query. A value containing one of them is rejected.

    """

    text = value.isoformat(sep=" ") if isinstance(value, datetime) else str(value)
    if any(char in text for char in "^,\n\r"):
        message = "Value -> '{}' contains a character an encoded query cannot hold ('^', ',' or a line break)".format(
            text
        )
        raise ValueError(message)

    return text


# A string value of a query criterion (no "^", "," or line break):
ServiceNowValue = Annotated[str, BeforeValidator(_check_value)]


@dataclass(frozen=True)
class ServiceNowCondition:
    """Marker of a query model field: the encoded query condition it becomes.

    A list value is joined with commas (operator "IN"), a bool becomes "true" / "false", a date "YYYY-MM-DD".

    Attributes:
        field (str):
            The field to filter on - also dot-walked, e.g. "account.name".
        op (str):
            The operator: "=", "IN", "LIKE" (contains), "STARTSWITH", ">=" or "<=". Defaults to "=".

    """

    field: str
    op: str = "="


def _condition_value(value: object) -> str:
    """Format the value of a condition."""

    if isinstance(value, list | tuple):
        return ",".join(_condition_value(item) for item in value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(value, date):  # the date criteria compare date-time fields - from the start of the day
        return value.isoformat() + " 00:00:00"

    return str(value)


def _empty_to_none(value: object) -> object:
    """Read the empty string of the Table API as None."""

    return None if value == "" else value


def _to_bool(value: object) -> object:
    """Read "true" / "false" (and "1" / "0") as bool."""

    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes"):
            return True
        if lowered in ("false", "0", "no"):
            return False
        if not lowered:
            return None

    return value


def _to_utc_datetime(value: object) -> object:
    """Read a date-time of the Table API ("2024-02-28 21:37:47", always UTC) as a datetime with time zone UTC."""

    if isinstance(value, str) and value:
        try:
            return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        except ValueError:
            return value  # another format - left to pydantic

    return _empty_to_none(value)


def _reference_value(value: object) -> object:
    """Read a reference as its sys_id - also from {"value", "link"} or {"value", "display_value"}."""

    if isinstance(value, dict):
        value = value.get("value")

    return _empty_to_none(value)


# Types of the response models:
ServiceNowStr = Annotated[str | None, BeforeValidator(_empty_to_none)]
ServiceNowBool = Annotated[bool | None, BeforeValidator(_to_bool)]
ServiceNowInt = Annotated[int | None, BeforeValidator(_empty_to_none)]
ServiceNowDateTime = Annotated[datetime | None, BeforeValidator(_to_utc_datetime)]
ServiceNowDate = Annotated[date | None, BeforeValidator(_empty_to_none)]
# A reference: the sys_id of the referenced record:
ServiceNowReference = Annotated[str | None, BeforeValidator(_reference_value)]


# ---------------------------------------------------------------------------
# Base classes
# ---------------------------------------------------------------------------


class ServiceNowResponseModel(BaseModel):
    """Base class of all models for records read from ServiceNow.

    The standard fields are typed; every other field - custom fields and fields of other field lists - is kept as
    it is (pydantic "extra" fields, see get_field()).

    """

    model_config = ConfigDict(
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="allow",
        field_title_generator=lambda name, _info: name.replace("_", " ").capitalize(),
    )

    @model_validator(mode="before")
    @classmethod
    def read_display_values(cls, data: object) -> object:
        """Read records requested with sysparm_display_value=all ({"value", "display_value"} per field) by value.

        Args:
            data (object):
                The record as ServiceNow returns it.

        Returns:
            object:
                The record with plain values.

        """

        if not isinstance(data, dict):
            return data

        return {
            key: value["value"] if isinstance(value, dict) and set(value) == {"value", "display_value"} else value
            for key, value in data.items()
        }

    # end method definition

    def get_field(self, name: str) -> object:
        """Get a field of the record by its ServiceNow name - modelled or not.

        Args:
            name (str):
                The ServiceNow field name, also a dot-walked one, e.g. "number", "u_platform_choice" or
                "account.name".

        Returns:
            object:
                The value, or None if the record doesn't have the field.

        """

        for attribute, info in type(self).model_fields.items():
            if name in (attribute, info.alias):
                return getattr(self, attribute)

        return (self.model_extra or {}).get(name)

    # end method definition

    def __repr__(self) -> str:
        """Return the record as compact JSON with the ServiceNow names, without empty (None) values.

        This is also what str() returns - for single models and for lists of models.

        """

        return self.model_dump_json(by_alias=True, exclude_none=True)

    # end method definition

    __str__ = __repr__


class ServiceNowQueryModel(BaseModel):
    """Base class of the query models of the ServiceNow list methods (get_<objects>() / iter_<objects>()).

    The subclasses declare typed criteria with a ServiceNowCondition marker and the table, default fields and
    order. All criteria must match. to_params() turns the query into the parameters of the Table API.

    """

    model_config = ConfigDict(extra="forbid")

    # The table, the default fields and the order of the subclass:
    TABLE: ClassVar[str] = ""
    DEFAULT_FIELDS: ClassVar[list[str]] = []
    ORDER_BY: ClassVar[str] = "sys_id"

    fields: list[ServiceNowField] | None = Field(
        default=None, description="The fields to read - replaces the default fields of the object."
    )
    extra_fields: list[ServiceNowField] | None = Field(
        default=None, description="Further fields to read in addition to the default fields, e.g. custom fields."
    )
    limit: int | None = Field(default=None, ge=1, description="Maximum number of results. None = all results.")
    page_size: int = Field(default=500, ge=1, le=10000, description="Records per request (page).")

    def table(self) -> str:
        """Return the table of the query.

        Returns:
            str:
                The table name.

        """

        return self.TABLE

    # end method definition

    def conditions(self) -> list[str]:
        """Return the conditions of the encoded query (they are joined with "^" = AND).

        Returns:
            list[str]:
                The conditions, e.g. ["numberINKB0530086,KB0530087", "active=true"].

        """

        conditions = []
        for name, info in type(self).model_fields.items():
            value = getattr(self, name)
            marker = next((m for m in info.metadata if isinstance(m, ServiceNowCondition)), None)
            if marker and value is not None and value != [] and value is not False:
                conditions.append("{}{}{}".format(marker.field, marker.op, _condition_value(value)))

        return conditions

    # end method definition

    def to_params(self) -> dict[str, str]:
        """Return the parameters of the list request (without sysparm_offset, which the paging sets).

        Returns:
            dict[str, str]:
                sysparm_query (conditions and a stable order for paging), sysparm_fields, sysparm_limit and
                sysparm_exclude_reference_link.

        """

        fields = list(dict.fromkeys([*(self.fields or self.DEFAULT_FIELDS), *(self.extra_fields or [])]))
        query = "^".join([*self.conditions(), "ORDERBY" + self.ORDER_BY])
        params = {
            "sysparm_query": query,
            "sysparm_limit": str(min(self.page_size, self.limit or self.page_size)),
            "sysparm_exclude_reference_link": "true",
        }
        if fields:
            params["sysparm_fields"] = ",".join(fields)

        return params

    # end method definition


# ---------------------------------------------------------------------------
# Support cases (sn_customerservice_case)
# ---------------------------------------------------------------------------


# Inherits from ServiceNowResponseModel. Result of ServiceNow.get_case(), get_cases() and iter_cases().
# Field-level access rules decide which fields a user gets - fields the user may not read are missing (None).
class ServiceNowCaseResponseModel(ServiceNowResponseModel):
    """A customer service case (support ticket)."""

    sys_id: ServiceNowStr = Field(default=None, description="ID of the case.")
    number: ServiceNowStr = Field(default=None, description="Case number, e.g. 'CS0665512'.")
    short_description: ServiceNowStr = Field(default=None, description="Subject of the case.")
    description: ServiceNowStr = Field(default=None, alias="u_description", description="Description (request).")
    state: ServiceNowStr = Field(default=None, description="State (choice value, e.g. '1' = New).")
    priority: ServiceNowStr = Field(default=None, description="Priority (choice value, e.g. '2' = High).")
    active: ServiceNowBool = Field(default=None, description="Whether the case is open.")
    account: ServiceNowReference = Field(default=None, description="ID of the customer account.")
    account_name: ServiceNowStr = Field(default=None, alias="account.name", description="Name of the account.")
    contact_name: ServiceNowStr = Field(default=None, alias="contact.name", description="Name of the contact.")
    product_name: ServiceNowStr = Field(default=None, alias="product.name", description="Name of the product.")
    assigned_to_name: ServiceNowStr = Field(default=None, alias="assigned_to.name", description="Assignee.")
    assignment_group_name: ServiceNowStr = Field(
        default=None, alias="assignment_group.name", description="Assignment group."
    )
    environment: ServiceNowStr = Field(default=None, alias="u_environment", description="Environment of the case.")
    external_case_number: ServiceNowStr = Field(
        default=None, alias="u_external_case_number", description="Case number at a partner, e.g. SAP."
    )
    opened_at: ServiceNowDateTime = Field(default=None, description="Time the case was opened.")
    resolved_at: ServiceNowDateTime = Field(default=None, description="Time the case was resolved.")
    closed_at: ServiceNowDateTime = Field(default=None, description="Time the case was closed.")
    sys_updated_on: ServiceNowDateTime = Field(default=None, description="Last change.")


# Search criteria of ServiceNow.get_cases() and iter_cases(). All given criteria must match.
class ServiceNowCaseQueryModel(ServiceNowQueryModel):
    """Query for customer service cases - all given criteria must match. Newest first."""

    TABLE: ClassVar[str] = "sn_customerservice_case"
    DEFAULT_FIELDS: ClassVar[list[str]] = [
        "sys_id", "number", "short_description", "state", "priority", "active", "account", "account.name",
        "contact.name", "product.name", "assigned_to.name", "assignment_group.name", "u_external_case_number",
        "opened_at", "resolved_at", "closed_at", "sys_updated_on",
    ]  # fmt: skip
    ORDER_BY: ClassVar[str] = "DESCopened_at"

    numbers: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("number", "IN")] = Field(
        default=None, description="Case numbers, e.g. ['CS0665512']."
    )
    account_ids: Annotated[list[ServiceNowSysId] | None, ServiceNowCondition("account", "IN")] = Field(
        default=None, description="IDs of customer accounts."
    )
    account_names: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("account.name", "IN")] = Field(
        default=None, description="Exact names of customer accounts."
    )
    product_names: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("product.name", "IN")] = Field(
        default=None, description="Exact product names."
    )
    external_case_numbers: Annotated[
        list[ServiceNowValue] | None, ServiceNowCondition("u_external_case_number", "IN")
    ] = Field(default=None, description="Case numbers at a partner, e.g. the 24-digit SAP number.")
    short_description_contains: Annotated[ServiceNowValue | None, ServiceNowCondition("short_description", "LIKE")] = (
        Field(default=None, description="Text the subject contains.")
    )
    open_only: Annotated[bool, ServiceNowCondition("active")] = Field(default=False, description="Only open cases.")
    opened_after: Annotated[date | None, ServiceNowCondition("opened_at", ">=")] = Field(
        default=None, description="Only cases opened on or after this day."
    )


# ---------------------------------------------------------------------------
# Customer accounts (customer_account)
# ---------------------------------------------------------------------------


# Inherits from ServiceNowResponseModel. Result of ServiceNow.get_account(), get_accounts() and iter_accounts().
class ServiceNowAccountResponseModel(ServiceNowResponseModel):
    """A customer account."""

    sys_id: ServiceNowStr = Field(default=None, description="ID of the account.")
    number: ServiceNowStr = Field(default=None, description="Account number, e.g. 'ACCT0012345'.")
    name: ServiceNowStr = Field(default=None, description="Name of the account.")
    street: ServiceNowStr = Field(default=None, description="Street.")
    city: ServiceNowStr = Field(default=None, description="City.")
    state: ServiceNowStr = Field(default=None, description="State or region.")
    zip: ServiceNowStr = Field(default=None, description="Postal code.")
    country: ServiceNowReference = Field(default=None, description="sys_id of the country (core_country).")
    country_name: ServiceNowStr = Field(default=None, alias="country.name", description="Name of the country.")
    phone: ServiceNowStr = Field(default=None, description="Phone number.")
    customer: ServiceNowBool = Field(default=None, description="Whether the account is a customer.")
    partner: ServiceNowBool = Field(default=None, description="Whether the account is a partner.")


# Search criteria of ServiceNow.get_accounts() and iter_accounts(). All given criteria must match.
class ServiceNowAccountQueryModel(ServiceNowQueryModel):
    """Query for customer accounts - all given criteria must match. Ordered by name."""

    TABLE: ClassVar[str] = "customer_account"
    DEFAULT_FIELDS: ClassVar[list[str]] = [
        "sys_id", "number", "name", "street", "city", "state", "zip", "country", "country.name", "phone", "customer",
        "partner",
    ]  # fmt: skip
    ORDER_BY: ClassVar[str] = "name"

    numbers: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("number", "IN")] = Field(
        default=None, description="Account numbers."
    )
    names: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("name", "IN")] = Field(
        default=None, description="Exact account names."
    )
    name_contains: Annotated[ServiceNowValue | None, ServiceNowCondition("name", "LIKE")] = Field(
        default=None, description="Text the account name contains, e.g. 'SNCF'."
    )
    countries: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("country.name", "IN")] = Field(
        default=None, description="Country names (core_country), e.g. ['France', 'United States of America']."
    )
    customers_only: Annotated[bool, ServiceNowCondition("customer")] = Field(
        default=False, description="Only accounts flagged as customer."
    )
    partners_only: Annotated[bool, ServiceNowCondition("partner")] = Field(
        default=False, description="Only accounts flagged as partner."
    )


# ---------------------------------------------------------------------------
# Knowledge base articles (kb_knowledge and OpenText's u_kb_template_* tables)
# ---------------------------------------------------------------------------


# Inherits from ServiceNowResponseModel. Result of ServiceNow.get_knowledge_article(), get_knowledge_articles()
# and iter_knowledge_articles().
class ServiceNowKnowledgeArticleResponseModel(ServiceNowResponseModel):
    """A knowledge base article (KBA)."""

    sys_id: ServiceNowStr = Field(default=None, description="ID of the article (version).")
    number: ServiceNowStr = Field(default=None, description="Article number, e.g. 'KB0530086'.")
    display_number: ServiceNowStr = Field(default=None, description="Number with version, e.g. 'KB0530086 v3.0'.")
    short_description: ServiceNowStr = Field(default=None, description="Title of the article.")
    meta_description: ServiceNowStr = Field(default=None, description="Summary of the article.")
    text: ServiceNowStr = Field(default=None, description="Body (HTML) - only read if requested in the fields.")
    workflow_state: ServiceNowStr = Field(default=None, description="State, e.g. 'published'.")
    published: ServiceNowDate = Field(default=None, description="Publication date.")
    language: ServiceNowStr = Field(default=None, description="Language, e.g. 'en'.")
    topic: ServiceNowStr = Field(default=None, description="Topic, e.g. 'General'.")
    latest: ServiceNowBool = Field(default=None, description="Whether it is the latest version.")
    active: ServiceNowBool = Field(default=None, description="Whether the article is active.")
    kb_knowledge_base: ServiceNowReference = Field(default=None, description="ID of the knowledge base.")
    kb_category: ServiceNowReference = Field(default=None, description="ID of the category.")
    category_name: ServiceNowStr = Field(
        default=None, alias="kb_category.full_category", description="Full name of the category."
    )
    related_products: ServiceNowStr = Field(
        default=None, description="IDs of related products (cmdb_model), comma-separated."
    )
    product_line: ServiceNowReference = Field(
        default=None, alias="u_product_line", description="ID of the product line."
    )
    sub_product_line: ServiceNowReference = Field(
        default=None, alias="u_sub_product_line", description="ID of the sub product line."
    )
    application: ServiceNowStr = Field(
        default=None,
        alias="u_application",
        description="IDs of the applications (u_ot_product_model), comma-separated.",
    )
    sys_view_count: ServiceNowInt = Field(default=None, description="Number of views.")
    sys_class_name: ServiceNowStr = Field(default=None, description="Table of the article, e.g. a template table.")
    sys_updated_on: ServiceNowDateTime = Field(default=None, description="Last change.")


# Search criteria of ServiceNow.get_knowledge_articles() and iter_knowledge_articles(). All given criteria must match.
class ServiceNowKnowledgeArticleQueryModel(ServiceNowQueryModel):
    """Query for knowledge base articles - all given criteria must match. Newest first.

    By default only the latest published version of each article is returned.

    """

    TABLE: ClassVar[str] = "kb_knowledge"
    DEFAULT_FIELDS: ClassVar[list[str]] = [
        "sys_id", "number", "display_number", "short_description", "meta_description", "workflow_state",
        "published", "language", "topic", "latest", "active", "kb_knowledge_base", "kb_category",
        "kb_category.full_category", "related_products", "u_product_line", "u_sub_product_line", "u_application",
        "sys_view_count", "sys_class_name", "sys_updated_on",
    ]  # fmt: skip
    ORDER_BY: ClassVar[str] = "DESCsys_updated_on"

    source_table: ServiceNowName = Field(
        default="kb_knowledge",
        description="The table - 'kb_knowledge' (all articles) or a template table such as "
        "'u_kb_template_technical_article_public'.",
    )
    numbers: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("number", "IN")] = Field(
        default=None, description="Article numbers, e.g. ['KB0530086']."
    )
    short_description_contains: Annotated[ServiceNowValue | None, ServiceNowCondition("short_description", "LIKE")] = (
        Field(default=None, description="Text the title contains.")
    )
    text_contains: Annotated[ServiceNowValue | None, ServiceNowCondition("text", "LIKE")] = Field(
        default=None, description="Text the body contains (slower than a title search)."
    )
    category_ids: Annotated[list[ServiceNowSysId] | None, ServiceNowCondition("kb_category", "IN")] = Field(
        default=None, description="IDs of categories."
    )
    application_id: Annotated[ServiceNowSysId | None, ServiceNowCondition("u_application", "LIKE")] = Field(
        default=None, description="ID of an application (u_ot_product_model) the article belongs to."
    )
    related_product_id: Annotated[ServiceNowSysId | None, ServiceNowCondition("related_products", "LIKE")] = Field(
        default=None, description="ID of a related product (cmdb_model)."
    )
    languages: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("language", "IN")] = Field(
        default=None, description="Languages, e.g. ['en']."
    )
    workflow_state: Annotated[ServiceNowValue | None, ServiceNowCondition("workflow_state")] = Field(
        default="published", description="State. Defaults to 'published'; None = all states."
    )
    latest_only: Annotated[bool, ServiceNowCondition("latest")] = Field(
        default=True, description="Only the latest version of each article."
    )
    updated_after: Annotated[date | None, ServiceNowCondition("sys_updated_on", ">=")] = Field(
        default=None, description="Only articles changed on or after this day."
    )

    def table(self) -> str:
        """Return the table of the query (source_table).

        Returns:
            str:
                The table name.

        """

        return self.source_table

    # end method definition


# ---------------------------------------------------------------------------
# Attachments (sys_attachment)
# ---------------------------------------------------------------------------


# Inherits from ServiceNowResponseModel. Result of ServiceNow.get_attachments().
class ServiceNowAttachmentResponseModel(ServiceNowResponseModel):
    """A file attached to a record, e.g. the PDF of a knowledge base article (without its content)."""

    sys_id: ServiceNowStr = Field(default=None, description="ID of the attachment - for download_attachment().")
    file_name: ServiceNowStr = Field(default=None, description="File name, e.g. 'Release Notes.pdf'.")
    content_type: ServiceNowStr = Field(default=None, description="Content type, e.g. 'application/pdf'.")
    size_bytes: ServiceNowInt = Field(default=None, description="Size of the file in bytes.")
    table_name: ServiceNowStr = Field(default=None, description="Table of the record the file is attached to.")
    table_sys_id: ServiceNowStr = Field(default=None, description="ID of the record the file is attached to.")
    sys_created_on: ServiceNowDateTime = Field(default=None, description="Creation.")
    sys_updated_on: ServiceNowDateTime = Field(default=None, description="Last change.")


# Search criteria of the attachments of records. Used by ServiceNow.get_attachments().
class ServiceNowAttachmentQueryModel(ServiceNowQueryModel):
    """Query for attachments - all given criteria must match. Ordered by file name."""

    TABLE: ClassVar[str] = "sys_attachment"
    DEFAULT_FIELDS: ClassVar[list[str]] = [
        "sys_id", "file_name", "content_type", "size_bytes", "table_name", "table_sys_id", "sys_created_on",
        "sys_updated_on",
    ]  # fmt: skip
    ORDER_BY: ClassVar[str] = "file_name"

    record_ids: Annotated[list[ServiceNowSysId] | None, ServiceNowCondition("table_sys_id", "IN")] = Field(
        default=None, description="IDs of the records the files are attached to."
    )


# Result of ServiceNow.download_attachment().
class ServiceNowDownloadModel(BaseModel):
    """A downloaded attachment."""

    path: str = Field(description="The file that was written.")
    file_name: str | None = Field(default=None, description="Name of the attachment in ServiceNow.")
    content_type: str | None = Field(default=None, description="Content type, e.g. 'application/pdf'.")
    size: int = Field(description="Size of the file in bytes.")


# ---------------------------------------------------------------------------
# Products (u_ot_product_model) and product versions (u_ot_product_model_version)
# ---------------------------------------------------------------------------


# Inherits from ServiceNowResponseModel. Result of ServiceNow.get_product(), get_products() and iter_products().
class ServiceNowProductResponseModel(ServiceNowResponseModel):
    """A product model of OpenText's product taxonomy (applications, product lines, SKUs)."""

    sys_id: ServiceNowStr = Field(default=None, description="ID of the product model.")
    name: ServiceNowStr = Field(default=None, description="Name, e.g. 'Content Server'.")
    display_name: ServiceNowStr = Field(default=None, description="Display name.")
    official_product_name: ServiceNowStr = Field(
        default=None, alias="u_official_product_name", description="Official product name."
    )
    short_description: ServiceNowStr = Field(default=None, description="Short description.")
    model_number: ServiceNowStr = Field(default=None, description="Model number, e.g. 'APP0578'.")
    status: ServiceNowStr = Field(default=None, description="Status, e.g. 'In Production'.")
    active: ServiceNowBool = Field(default=None, alias="u_active", description="Whether the product is active.")
    classification: ServiceNowStr = Field(default=None, alias="u_classification", description="Classification.")
    taxonomy_level: ServiceNowStr = Field(default=None, alias="u_taxonomy_level", description="Level in the taxonomy.")
    taxonomy_parent: ServiceNowReference = Field(
        default=None, alias="u_taxonomy_parent", description="ID of the parent in the taxonomy."
    )
    parent_product_model: ServiceNowReference = Field(
        default=None, alias="u_parent_product_model", description="ID of the parent product model."
    )
    parent_product_name: ServiceNowStr = Field(
        default=None, alias="u_parent_product_model.name", description="Name of the parent product model."
    )
    sub_product_line: ServiceNowReference = Field(
        default=None, alias="u_sub_product_line", description="ID of the sub product line."
    )
    high_level_lob: ServiceNowStr = Field(default=None, alias="u_high_level_lob", description="Line of business.")
    market_segment: ServiceNowStr = Field(default=None, alias="u_market_segment", description="Market segment.")
    product_class: ServiceNowStr = Field(default=None, alias="u_product_class", description="Product class.")
    customer_portal_name: ServiceNowStr = Field(
        default=None, alias="u_customer_portal_name", description="Name in the support portal."
    )
    sys_updated_on: ServiceNowDateTime = Field(default=None, description="Last change.")


# Search criteria of ServiceNow.get_products() and iter_products(). All given criteria must match.
class ServiceNowProductQueryModel(ServiceNowQueryModel):
    """Query for product models - all given criteria must match. Ordered by name."""

    TABLE: ClassVar[str] = "u_ot_product_model"
    DEFAULT_FIELDS: ClassVar[list[str]] = [
        "sys_id", "name", "display_name", "u_official_product_name", "short_description", "model_number", "status",
        "u_active", "u_classification", "u_taxonomy_level", "u_taxonomy_parent", "u_parent_product_model",
        "u_parent_product_model.name", "u_sub_product_line", "u_high_level_lob", "u_market_segment",
        "u_product_class", "u_customer_portal_name", "sys_updated_on",
    ]  # fmt: skip
    ORDER_BY: ClassVar[str] = "name"

    sys_ids: Annotated[list[ServiceNowSysId] | None, ServiceNowCondition("sys_id", "IN")] = Field(
        default=None, description="IDs of product models, e.g. from the u_application field of an article."
    )
    names: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("name", "IN")] = Field(
        default=None, description="Exact names."
    )
    name_contains: Annotated[ServiceNowValue | None, ServiceNowCondition("name", "LIKE")] = Field(
        default=None, description="Text the name contains."
    )
    model_numbers: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("model_number", "IN")] = Field(
        default=None, description="Model numbers, e.g. ['APP0578']."
    )
    parent_ids: Annotated[list[ServiceNowSysId] | None, ServiceNowCondition("u_parent_product_model", "IN")] = Field(
        default=None, description="IDs of parent product models."
    )
    active_only: Annotated[bool, ServiceNowCondition("u_active")] = Field(
        default=False, description="Only active product models."
    )


# Inherits from ServiceNowResponseModel. Result of ServiceNow.get_product_versions() and iter_product_versions().
class ServiceNowProductVersionResponseModel(ServiceNowResponseModel):
    """A version of a product model."""

    sys_id: ServiceNowStr = Field(default=None, description="ID of the version.")
    version_name: ServiceNowStr = Field(default=None, alias="u_version_name", description="Version, e.g. '24.4'.")
    display_name: ServiceNowStr = Field(default=None, alias="u_display_name", description="Display name.")
    product_model: ServiceNowReference = Field(default=None, alias="u_product_model", description="ID of the product.")
    product_name: ServiceNowStr = Field(
        default=None, alias="u_product_model.name", description="Name of the product model."
    )
    release_date: ServiceNowDate = Field(default=None, alias="u_release_date", description="Release date.")
    sustaining_date: ServiceNowDate = Field(
        default=None, alias="u_sustaining_date", description="Start of sustaining maintenance."
    )
    active: ServiceNowBool = Field(default=None, alias="u_active", description="Whether the version is active.")


# Search criteria of ServiceNow.get_product_versions() and iter_product_versions(). All given criteria must match.
class ServiceNowProductVersionQueryModel(ServiceNowQueryModel):
    """Query for versions of product models - all given criteria must match. Newest release first."""

    TABLE: ClassVar[str] = "u_ot_product_model_version"
    DEFAULT_FIELDS: ClassVar[list[str]] = [
        "sys_id", "u_version_name", "u_display_name", "u_product_model", "u_product_model.name", "u_release_date",
        "u_sustaining_date", "u_active",
    ]  # fmt: skip
    ORDER_BY: ClassVar[str] = "DESCu_release_date"

    product_ids: Annotated[list[ServiceNowSysId] | None, ServiceNowCondition("u_product_model", "IN")] = Field(
        default=None, description="IDs of product models."
    )
    product_names: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("u_product_model.name", "IN")] = Field(
        default=None, description="Exact names of product models."
    )
    version_names: Annotated[list[ServiceNowValue] | None, ServiceNowCondition("u_version_name", "IN")] = Field(
        default=None, description="Versions, e.g. ['24.4']."
    )
    active_only: Annotated[bool, ServiceNowCondition("u_active")] = Field(
        default=False, description="Only active versions."
    )
