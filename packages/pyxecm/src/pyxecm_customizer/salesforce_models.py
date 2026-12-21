"""Pydantic models for the Salesforce REST API used by the Salesforce class (see salesforce.py).

The module contains:
* The field map keys (FIELD_MAP_KEYS): the org-specific (custom) fields the getters read and filter on.
* Markers that turn query model fields into SOQL conditions (SOQLCondition, SOQLFixedCondition).
* Base classes: SalesforceResponseModel (all records read from Salesforce) and SalesforceQueryModel
  (search criteria of the list and iterator methods).
* Query models (e.g. SalesforceOpportunityQueryModel) - the search criteria of Salesforce.get_opportunities()
  and Salesforce.iter_opportunities().
* Response models (e.g. SalesforceOpportunityResponseModel) - typed results of the read methods.
* Create models (e.g. SalesforceAccountModel) - validated data of the create methods, converted into the
  payload with to_salesforce(); to_salesforce_update() validates the changes of the update methods.
* Result models of the write methods (SalesforceSaveResultModel).

Class hierarchy - the subclasses mostly declare fields, the behavior comes from the base classes:

    SalesforceResponseModel           parse Salesforce records, keep unmodelled fields, str() = compact JSON
    ├── *ResponseModel                results of Salesforce.get_*() / iter_*()
    └── SalesforceSaveResultModel     result of Salesforce.create_*() / add_*() / upsert_record()
    SalesforceCreateModel             to_salesforce() / to_salesforce_update() = the payload, custom fields allowed
    └── *Model                        data of Salesforce.create_*() / add_*(), changes of the update methods
    SalesforceQueryModel              to_soql_filters() = the filter of the SOQL query
    └── *QueryModel                   search criteria of Salesforce.get_*s() / iter_*s()

Salesforce records are open-ended: every org has its own custom fields ("...__c"), a getter can be told to
read any field (`fields`), and relationship fields come back as nested records ("Account": {"Name": ...}).
The response models therefore type the standard fields and keep every other field as it is (pydantic
"extra" fields, see SalesforceResponseModel.get_field()).

The Python attribute names of the response models are snake case, the aliases are the Salesforce API field
names. Both can be used to initialize the models; serialization (str(), model_dump(by_alias=True)) uses the
Salesforce names. Query models have no aliases: their fields are search criteria, not Salesforce fields.

See salesforce.py for the documentation of the Salesforce APIs.
"""

__author__ = "Dr. Marc Diefenbruch"
__copyright__ = "Copyright (C) 2024-2026, OpenText"
__credits__ = ["Kai-Philip Gatzweiler"]
__maintainer__ = "Dr. Marc Diefenbruch"
__email__ = "mdiefenb@opentext.com"

import re
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Annotated, ClassVar, Literal, Self, get_args, get_origin

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationInfo,
    field_validator,
    model_validator,
)

# ---------------------------------------------------------------------------
# Field map and SOQL names
# ---------------------------------------------------------------------------

# The names of the field map of the Salesforce class: key -> what the field means and the object its name is
# relative to. A getter adds the mapped fields of its object to its default fields, and the query fields that
# filter on a mapped field (e.g. `sap_numbers`) need the key - without it the query is refused.
FIELD_MAP_KEYS = {
    "currency": "currency code of a record, usually 'CurrencyIsoCode' (multi-currency orgs only); any object",
    "sap_customer_number": "SAP customer number of an Account",
    "master_parent": "master parent of an Account, a relationship path like 'Master_Parent_Account__r.Name'",
    "incremental_ncv": "incremental NCV of an Opportunity",
    "previous_record_type": "previous record type of an Opportunity",
    "partner": "primary partner of an Opportunity, a relationship path like 'Partner_Account__r.Name'",
    "ncv": "NCV of an OpportunityLineItem",
    "acv": "ACV of an OpportunityLineItem",
    "sales_geography": "sales geography of an Opportunity (top level of the sales hierarchy, e.g. 'Americas')",
    "sales_market": "sales market of an Opportunity (below the geography, e.g. 'US East')",
    "sales_sub_market": "sales sub-market of an Opportunity (below the market, e.g. 'ALPS')",
    "sales_team": "sales team of an Opportunity (lowest level of the sales hierarchy)",
    "product_suite": "P2 solution suite of a Product2 (also read through the line's Product2)",
    "master_product": "P6 master product of a Product2 (also read through the line's Product2)",
    "product_family": "P4 family of a Product2",
    "submarket": "submarket of a Product2",
    "market_domain": "market domain of a Product2",
    # The other org-specific fields of a Product2 (product hierarchy, classification, pricing rules). Each one is
    # read by the product getters and typed on SalesforceProductResponseModel (see its MAPPED_FIELDS):
    "product_group": "P1 group of a Product2 (top of the product hierarchy)",
    "product_center": "P3 center of a Product2",
    "product_line": "P5 line of a Product2",
    "reporting_product": "P7 product of a Product2 (bottom of the product hierarchy)",
    "product_portfolio": "product portfolio of a Product2",
    "business_network_product_group": "Business Network product group of a Product2",
    "product_type": "type of product of a Product2, e.g. 'SaaS', 'License' or 'Maintenance'",
    "product_type_override": "override of the type of product of a Product2",
    "saas_subtype": "SaaS subtype of a Product2, e.g. 'Single Tenant'",
    "eula_category": "EULA category of a Product2, e.g. 'Volume/Capacity-Based License Models'",
    "units": "unit of measure a Product2 is sold in, e.g. 'AI Unit' or 'Named User'",
    "third_party_content": "whether a Product2 contains third-party content",
    "special_product_tracking": "special tracking category of a Product2",
    "product_tax_code": "tax code of a Product2",
    "gsa_status": "GSA (US government price schedule) status of a Product2",
    "renewal_action": "renewal action of a Product2",
    "corporate_owner": "corporate owner of a Product2 (the owning company)",
    "product_manager": "product manager of a Product2, a relationship path like 'Product_Manager__r.Name'",
    "maintenance_product": "maintenance or license counterpart of a Product2, a path like 'MaintenanceProduct__r.ProductCode'",
    "list_price": "list price of a Product2 (in its currency)",
    "maximum_sales_discount": "maximum sales discount of a Product2 in percent",
    "minimum_quantity": "minimum order quantity of a Product2",
    "maximum_quantity": "maximum order quantity of a Product2",
    "fixed_quantities": "fixed quantities a Product2 can be ordered in",
    "product_restrictions": "sales restrictions of a Product2 (multi-select picklist, e.g. 'Product Manager Approval')",
    "product_specific_terms": "product-specific (contract) terms of a Product2",
    "renewals_only": "whether a Product2 can only be sold on renewals",
    "common_product": "whether a Product2 is a common product shared across business units",
    "extended_maintenance": "whether a Product2 is an extended maintenance product",
    "legacy_product_code": "legacy product code of a Product2",
    "group_product_sort": "sort position of a Product2 within its product group",
}

# A Salesforce object or field name, or a relationship path, e.g. "Account", "Parent.Name" or "MCV__c".
# Names are written into SOQL as they are, so only these characters are allowed:
SOQL_NAME_PATTERN = r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)*"

# The API name of a field that a create model doesn't declare: a standard field ("Industry") starts with a
# capital letter, a custom field ends with "__c" - in any case and with a namespace ("ns__Score__c").
API_NAME_PATTERN = r"[A-Z][A-Za-z0-9_]*|[A-Za-z][A-Za-z0-9_]*__c"

SOQLName = Annotated[str, StringConstraints(pattern="^" + SOQL_NAME_PATTERN + "$")]

# A 15 (case-sensitive) or 18 character (case-insensitive) Salesforce record ID, e.g. "001D0000023spJGIAY":
SALESFORCE_ID_PATTERN = r"[A-Za-z0-9]{15}([A-Za-z0-9]{3})?"
SalesforceId = Annotated[str, StringConstraints(pattern="^" + SALESFORCE_ID_PATTERN + "$")]


def _date_only(annotation: object, value: object) -> object:
    """Cut a timestamp to its date for a date field - payloads often carry "2024-01-01T10:00:00Z" for a date.

    Args:
        annotation (object):
            The type annotation of the field.
        value (object):
            The input value.

    Returns:
        object:
            The date part of a timestamp (string or datetime) if the field is a date, else the value unchanged.

    """

    if date not in (annotation, *get_args(annotation)):
        return value
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, str) and re.match(r"\d{4}-\d{2}-\d{2}[T ]", value):
        return value[:10]

    return value


# ---------------------------------------------------------------------------
# SOQL markers of the query models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SOQLCondition:
    """Marks a query model field as a SOQL condition on a Salesforce field (see SalesforceQueryModel).

    The value of the query field is the value (or the list of values) to search for. Values never become part
    of the SOQL text unescaped: the Salesforce class quotes and escapes them when it builds the query.

    Attributes:
        field (str):
            The Salesforce field the condition is on, e.g. "AccountId" or "Account.Name". A placeholder in
            braces stands for the field of the org's field map, e.g. "Account.{sap_customer_number}" (see
            FIELD_MAP_KEYS).
        group (Literal["any", "all"]):
            "any" = an alternative (the record must match at least one condition of the group, e.g. one of
            several account identifiers), "all" = the record must match the condition. Defaults to "all".
        operator (Literal["in", "like"]):
            "in" = the field has one of the values (exact, case-insensitive), "like" = the field contains the
            text (case-insensitive). Defaults to "in".
        criterion (bool):
            Whether the condition counts as a search criterion of its own (see
            SalesforceQueryModel.check_criterion()). False for conditions that only narrow a search and would
            match a large part of the object on their own, e.g. a status. Defaults to True.

    """

    field: str
    group: Literal["any", "all"] = "all"
    operator: Literal["in", "like"] = "in"
    criterion: bool = True

    def resolve(self, field_map: dict[str, str], parameter: str) -> str:
        """Return the Salesforce field of the condition, with the field map placeholder replaced.

        Args:
            field_map (dict[str, str]):
                The field map of the Salesforce object (key in FIELD_MAP_KEYS -> field name in the org).
            parameter (str):
                The query field the condition belongs to, for the error message.

        Returns:
            str:
                The field, e.g. "Account.SAPCustomerNumber__c" for "Account.{sap_customer_number}".

        Raises:
            ValueError:
                If the field map has no entry for the placeholder.

        """

        if "{" not in self.field:
            return self.field

        key = self.field[self.field.index("{") + 1 : self.field.index("}")]
        if not field_map.get(key):
            message = "the criterion '{}' needs the field map key '{}' ({}): pass field_map to Salesforce()".format(
                parameter, key, FIELD_MAP_KEYS.get(key, "unknown key")
            )
            raise ValueError(message)

        return self.field.replace("{" + key + "}", field_map[key])

    # end method definition


@dataclass(frozen=True)
class SOQLProductSubquery(SOQLCondition):
    """Match opportunities with or without a product on any of their lines."""

    exclude: bool = False


@dataclass(frozen=True)
class SOQLFixedCondition:
    """Marks a query model field as a fixed SOQL condition that applies if the field is set (see SalesforceQueryModel).

    Used for flags (e.g. open_only -> "IsClosed = false"), validated numbers (e.g. closed_within_months ->
    "... LAST_N_MONTHS:24") and dates (e.g. active_on -> "StartDate <= 2026-12-01 ..."). The condition is SOQL
    written here - never text from the caller: the only values put into it are validated numbers and dates.

    Attributes:
        condition (str):
            The SOQL condition, e.g. "IsClosed = false". "{value}" is replaced by the value of an int field or the
            SOQL date literal (YYYY-MM-DD) of a date field.

    """

    condition: str

    def to_soql(self, value: bool | int | date) -> str | None:
        """Return the condition for a field value.

        Args:
            value (bool | int | date):
                The value of the query field.

        Returns:
            str | None:
                The condition, or None if the field is not set (False or None).

        """

        if value is None or value is False:
            return None

        if "{value}" not in self.condition or isinstance(value, bool):
            return self.condition
        literal = value.isoformat() if isinstance(value, date) else str(int(value))

        return self.condition.replace("{value}", literal)

    # end method definition


@dataclass
class SOQLFilters:
    """The filter of a SOQL query, as SalesforceQueryModel.to_soql_filters() returns it.

    A record matches if it matches at least one entry of the "any" group (any_of / any_contains, if there are
    any), every entry of the "all" group (all_of / all_contains) and every fixed condition (where).

    Attributes:
        any_of (dict[str, list[str]]):
            Field -> values; an alternative of the "any" group (SOQL "IN").
        any_contains (dict[str, str]):
            Field -> text; an alternative of the "any" group (SOQL "LIKE").
        all_of (dict[str, list[str]]):
            Field -> values; the record must match (SOQL "IN").
        all_contains (dict[str, str]):
            Field -> text; the record must contain it (SOQL "LIKE").
        where (list[str]):
            Fixed SOQL conditions (from SOQLFixedCondition), combined with AND.
        product_subqueries (list[tuple[str, list[str], bool]]):
            Product field, values and exclusion flag for opportunity-level product conditions.

    """

    any_of: dict[str, list[str]] = field(default_factory=dict)
    any_contains: dict[str, str] = field(default_factory=dict)
    all_of: dict[str, list[str]] = field(default_factory=dict)
    all_contains: dict[str, str] = field(default_factory=dict)
    where: list[str] = field(default_factory=list)
    product_subqueries: list[tuple[str, list[str], bool]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Base classes
# ---------------------------------------------------------------------------


class SalesforceResponseModel(BaseModel):
    """Base class of all models for records read from Salesforce.

    The Python attribute names are snake case, the aliases are the Salesforce API field names. Both can be used
    to initialize the models. The standard fields are typed (e.g. dates become date objects); every other field
    of the record - custom fields of the org ("...__c"), fields a caller asked for with `fields`, related records
    that are not modelled - is kept as it is (pydantic "extra" fields, see get_field()).

    Direct subclasses are the response models (*ResponseModel) that the Salesforce read methods validate the
    records with (model_validate()), e.g. Salesforce.get_opportunity().

    """

    model_config = ConfigDict(
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        extra="allow",
        # Readable titles in the JSON schema ("Close date") instead of titles derived from the API names:
        field_title_generator=lambda name, _info: name.replace("_", " ").capitalize(),
    )

    @model_validator(mode="before")
    @classmethod
    def drop_attributes(cls, data: object) -> object:
        """Drop the "attributes" entry (object type and URL) that Salesforce adds to every record.

        The Salesforce class removes it before validation already (also from related records); this keeps
        records that are validated directly free of it as well.

        Args:
            data (object):
                The input data of the model (a dict with Salesforce or attribute names).

        Returns:
            object:
                The data without "attributes" - other values are unchanged.

        """

        if not isinstance(data, dict):
            return data

        return {key: value for key, value in data.items() if key != "attributes"}

    # end method definition

    def get_field(self, path: str) -> object:
        """Get a field of the record by its Salesforce name - modelled or not - also through related records.

        Use it for the org-specific fields of the field map, which are not modelled, e.g.
        opportunity.get_field("Account.SAPCustomerNumber__c") or line.get_field("Product2.MasterProduct__c").

        Args:
            path (str):
                The Salesforce field name or relationship path, e.g. "StageName", "MCV__c" or "Account.Name".

        Returns:
            object:
                The value, or None if the record (or a related record on the path) doesn't have the field.

        """

        value: object = self
        for part in path.split("."):
            if isinstance(value, SalesforceResponseModel):
                name = next(
                    (name for name, info in type(value).model_fields.items() if part in (name, info.alias)),
                    None,
                )
                value = getattr(value, name) if name else (value.model_extra or {}).get(part)
            elif isinstance(value, dict):
                value = value.get(part)
            else:
                return None

        return value

    # end method definition

    @property
    def custom_fields(self) -> dict[str, object]:
        """The custom fields of the record ("...__c"), e.g. {"SAPCustomerNumber__c": "4711"}.

        Only the fields the record was read with: the single getters (e.g. Salesforce.get_account()) read all
        fields, the search methods the default fields plus the `fields` / `extra_fields` of the query. Custom
        fields of related records stay in the related record, e.g. get_field("Account.Segment__c").

        Returns:
            dict[str, object]:
                The custom fields by their Salesforce API name - empty if the record has none.

        """

        return {name: value for name, value in (self.model_extra or {}).items() if name.endswith("__c")}

    # end method definition

    def __repr__(self) -> str:
        """Return the record as compact JSON with the Salesforce field names, without empty (None) values.

        This is also what str() returns - for single models and for lists of models (str(list) uses the repr
        of the elements).

        """

        return self.model_dump_json(by_alias=True, exclude_none=True)

    # end method definition

    __str__ = __repr__


class SalesforceQueryModel(BaseModel):
    """Base class of the search criteria for Salesforce records (list and iterator methods).

    The fields of the subclasses are the search criteria. Fields with a SOQLCondition in their metadata become
    conditions on a Salesforce field, fields with a SOQLFixedCondition add a fixed condition when they are set;
    fields that are None (or empty lists) are ignored. At least one SOQLCondition criterion is required, as the
    objects are large (there is no "all opportunities").

    The subclasses define:
    * OBJECT_TYPE: the Salesforce object, e.g. "Opportunity".
    * ORDER_BY: the fixed sort order of the results (a SOQL ORDER BY clause without the keywords), or None.
    * SORT_PROPERTIES (optional): for models with the fields `sort_by` and `sort_direction` - the ORDER BY
      clause per sort_by value ("{direction}" becomes ASC / DESC). It replaces ORDER_BY (see order_by()).

    They inherit `fields`, `limit` and to_soql_filters(). They are the query parameter of the Salesforce list
    methods, e.g. Salesforce.get_opportunities(), which pass them to Salesforce._iter_records(). Their JSON
    schema serves as the parameters, so callers give readable criteria, not SOQL.

    """

    model_config = ConfigDict(
        extra="forbid",
        validate_default=True,
        field_title_generator=lambda name, _info: name.replace("_", " ").capitalize(),
    )

    # The Salesforce object of the query:
    OBJECT_TYPE: ClassVar[str] = ""
    # The sort order (SOQL ORDER BY without the keywords), e.g. "CloseDate DESC". None = Salesforce's order:
    ORDER_BY: ClassVar[str | None] = None
    # The ORDER BY clause per sort_by value of models that can be sorted ("{direction}" = ASC / DESC). Every clause
    # ends with the Id, so the order is unambiguous and a limit always gives the same records:
    SORT_PROPERTIES: ClassVar[dict[str, str]] = {}

    fields: list[SOQLName] | None = Field(
        default=None,
        description=(
            "The Salesforce fields to read; relationship fields use dots, e.g. 'Account.Name'. "
            "None = the default fields of the object (standard fields plus the mapped fields of the org)."
        ),
    )
    extra_fields: list[SOQLName] | None = Field(
        default=None,
        description=(
            "Fields to read in addition to `fields` (or the default fields), typically custom fields of the org, "
            "e.g. ['Region__c', 'Account.Segment__c']. Read them with get_field() or custom_fields."
        ),
    )
    limit: int | None = Field(default=None, ge=1, description="Maximum number of results. None = all results.")

    def order_by(self) -> str | None:
        """Return the sort order of the query (SOQL ORDER BY without the keywords).

        Returns:
            str | None:
                The clause of the selected sort_by value with its direction (models with SORT_PROPERTIES), else
                the fixed ORDER_BY; None = Salesforce's order.

        """

        sort_by = getattr(self, "sort_by", None)
        if not sort_by or sort_by not in self.SORT_PROPERTIES:
            return self.ORDER_BY

        return self.SORT_PROPERTIES[sort_by].format(direction=str(getattr(self, "sort_direction", "asc")).upper())

    # end method definition

    @model_validator(mode="after")
    def check_criterion(self) -> Self:
        """Require at least one criterion that is a condition on a Salesforce field.

        Flags such as open_only don't count: they narrow a search, but on their own they would read a large
        part of the object.

        Raises:
            ValueError:
                If no SOQLCondition criterion is set.

        """

        criteria = [
            name
            for name, info in type(self).model_fields.items()
            if any(isinstance(item, SOQLCondition) and item.criterion for item in info.metadata)
        ]
        if not any(getattr(self, name) not in (None, [], "") for name in criteria):
            message = "{} needs at least one of the criteria: {}".format(type(self).__name__, ", ".join(criteria))
            raise ValueError(message)

        return self

    # end method definition

    def to_soql_filters(self, field_map: dict[str, str]) -> SOQLFilters:
        """Return the filter of the SOQL query for the search criteria.

        Args:
            field_map (dict[str, str]):
                The field map of the Salesforce object - resolves the placeholders of the conditions on
                org-specific fields (see SOQLCondition.resolve()).

        Returns:
            SOQLFilters:
                The conditions, in the order of the fields of the model.

        Raises:
            ValueError:
                If a criterion needs a field that the field map doesn't have.

        """

        filters = SOQLFilters()
        for name, info in type(self).model_fields.items():
            value = getattr(self, name)
            if value in (None, [], ""):
                continue
            for marker in info.metadata:
                if isinstance(marker, SOQLFixedCondition):
                    condition = marker.to_soql(value)
                    if condition:
                        filters.where.append(condition)
                elif isinstance(marker, SOQLProductSubquery):
                    soql_field = marker.resolve(field_map=field_map, parameter=name)
                    filters.product_subqueries.append((soql_field, list(value), marker.exclude))
                elif isinstance(marker, SOQLCondition):
                    soql_field = marker.resolve(field_map=field_map, parameter=name)
                    if marker.operator == "like":
                        target = filters.any_contains if marker.group == "any" else filters.all_contains
                        target[soql_field] = str(value)
                    else:
                        target = filters.any_of if marker.group == "any" else filters.all_of
                        target[soql_field] = [str(item) for item in value] if isinstance(value, list) else [str(value)]

        if len(filters.product_subqueries) > 2:
            message = "Salesforce allows at most two product inclusion or exclusion subqueries"
            raise ValueError(message)
        return filters

    # end method definition


class SalesforceCreateModel(BaseModel):
    """Base class of the models used to create Salesforce records (sObject create).

    Serialization uses the Salesforce API field names (aliases), so to_salesforce() returns the payload as the
    sObject resource expects it. The subclasses (e.g. SalesforceAccountModel) declare the standard fields with
    their validations (required fields, types, dates) and inherit:
    * to_salesforce(): the payload of the Salesforce create methods, e.g. Salesforce.create_account().
    * check_extra_field_names(): every org has its own custom fields, so fields that are not modelled can be set
      with their Salesforce API name, e.g. "Price__c", "region__c" or the field "ns__Score__c" of a managed
      package. A standard field name starts with a capital letter and a custom field name ends with "__c" - an
      unknown name that is neither (e.g. a misspelled attribute name such as "acount_id") is rejected before
      anything is sent. Example: SalesforceAccountModel(name="Acme", SAPCustomerNumber__c="4711").

    Unlike the SAP create models, unknown fields with an API name are passed on: Salesforce itself rejects a
    field that doesn't exist (INVALID_FIELD) - and creates nothing.

    """

    model_config = ConfigDict(
        validate_by_name=True,
        validate_by_alias=True,
        serialize_by_alias=True,
        validate_default=True,
        extra="allow",
        field_title_generator=lambda name, _info: name.replace("_", " ").capitalize(),
    )

    @model_validator(mode="before")
    @classmethod
    def check_extra_field_names(cls, data: object) -> object:
        """Accept fields that are not modelled only with a Salesforce API name (no relationship paths).

        Args:
            data (object):
                The input data of the model (a dict with attribute or Salesforce names).

        Returns:
            object:
                The data, unchanged.

        Raises:
            ValueError:
                If a field is neither modelled nor a Salesforce API name.

        """

        if not isinstance(data, dict):
            return data

        known = set(cls.model_fields) | {info.alias for info in cls.model_fields.values() if info.alias}
        unknown = sorted(key for key in data if key not in known and not re.fullmatch(API_NAME_PATTERN, str(key)))
        if unknown:
            message = (
                "Unknown field(s) -> {} for {} - use the modelled fields or the Salesforce API name of a field "
                "(e.g. 'MyField__c')".format(unknown, cls.__name__)
            )
            raise ValueError(message)
        twice = sorted(name for name, info in cls.model_fields.items() if name in data and info.alias in data)
        if twice:
            message = "Field(s) -> {} given twice, with the attribute and the Salesforce name".format(twice)
            raise ValueError(message)

        return data

    # end method definition

    @field_validator("*", mode="before")
    @classmethod
    def date_from_timestamp(cls, value: object, info: ValidationInfo) -> object:
        """Accept a timestamp for a date field (e.g. "2024-01-01T10:00:00Z" from a payload) - its date is used.

        Args:
            value (object):
                The input value of the field.
            info (ValidationInfo):
                The validation context with the name of the field.

        Returns:
            object:
                The date part of a timestamp for a date field, other values unchanged.

        """

        field_info = cls.model_fields.get(info.field_name or "")

        return _date_only(field_info.annotation, value) if field_info else value

    # end method definition

    def to_salesforce(self) -> dict:
        """Return the payload of the sObject create request.

        Returns:
            dict:
                The fields with their Salesforce API names; unset (None) fields are omitted so Salesforce applies
                its defaults. Dates are ISO strings ("2026-12-31").

        """

        return self.model_dump(mode="json", exclude_none=True)

    # end method definition

    @classmethod
    def to_salesforce_update(cls, changes: dict) -> dict:
        """Return the payload to update (PATCH) individual fields of an existing record.

        Each changed value of a modelled field is validated and serialized with the definition of that field
        (type, length, date format) - so updates get the same treatment as creates. Validations that span
        several fields (e.g. the alias default of SalesforceUserModel) are not applied, as the other fields of
        the record are not known. Fields that are not modelled are passed on with their Salesforce API name
        (custom fields, see check_extra_field_names()). None clears a field that is not required.

        Args:
            changes (dict):
                The fields to change - with snake case attribute names or Salesforce API names, e.g.
                {"title": "Manager", "Region__c": "EMEA"}.

        Returns:
            dict:
                The payload with Salesforce API names.

        Raises:
            ValueError:
                If a field is unknown or not a Salesforce field (e.g. "profile_name"), or a value is invalid
                (pydantic.ValidationError is a ValueError).

        Example:
            >>> SalesforceUserModel.to_salesforce_update({"title": "Manager", "Region__c": "EMEA"})
            {'Title': 'Manager', 'Region__c': 'EMEA'}

        """

        fields = {}
        for name, info in cls.model_fields.items():
            fields[name] = info
            if info.alias:
                fields[info.alias] = info

        payload = {}
        for key, value in changes.items():
            info = fields.get(key)
            if info is None:
                if not re.fullmatch(API_NAME_PATTERN, str(key)):
                    message = (
                        "Unknown field -> '{}' for {} - use the modelled fields or the Salesforce API name of a "
                        "field (e.g. 'MyField__c')".format(key, cls.__name__)
                    )
                    raise ValueError(message)
                payload[key] = value
                continue
            if info.exclude or not info.alias:
                message = "Field -> '{}' of {} is not a Salesforce field and cannot be changed".format(
                    key, cls.__name__
                )
                raise ValueError(message)
            if info.alias in payload:
                message = "Field -> '{}' given twice, with the attribute and the Salesforce name".format(info.alias)
                raise ValueError(message)
            adapter = TypeAdapter(info.rebuild_annotation())
            validated = adapter.validate_python(_date_only(info.annotation, value))
            payload[info.alias] = adapter.dump_python(validated, mode="json")

        return payload

    # end method definition


# ---------------------------------------------------------------------------
# Related records and generic records
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. A related record of which only the name is read, e.g. "Owner.Name"
# (the owner can be a user or a queue, so it isn't a SalesforceUserResponseModel).
class SalesforceRelatedRecordResponseModel(SalesforceResponseModel):
    """A related record of which only a few fields are read, e.g. the owner of an opportunity ("Owner.Name")."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the record.")
    name: str | None = Field(default=None, alias="Name", description="Name of the record.")


# Inherits from SalesforceResponseModel. Result of Salesforce.get_object_by_id() and Salesforce.get_object() -
# a record of any object type; all its fields except the ID are extra fields (see get_field()).
class SalesforceRecordResponseModel(SalesforceResponseModel):
    """A record of any Salesforce object type, with all the fields read."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the record.")


# ---------------------------------------------------------------------------
# Accounts
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. Result of Salesforce.get_account(), get_accounts() and
# iter_accounts(); also the related account of opportunities, contacts and cases ("Account.Name").
class SalesforceAccountResponseModel(SalesforceResponseModel):
    """A Salesforce account (object Account). A customer usually has many: one per legal entity, plus duplicates."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the account ('001...').")
    name: str | None = Field(default=None, alias="Name", description="Name of the account.")
    account_number: str | None = Field(default=None, alias="AccountNumber", description="Account number.")
    type: str | None = Field(default=None, alias="Type", description="Type, e.g. 'Customer' or 'Prospect'.")
    industry: str | None = Field(default=None, alias="Industry", description="Industry of the account.")
    billing_country: str | None = Field(default=None, alias="BillingCountry", description="Billing country.")
    billing_city: str | None = Field(default=None, alias="BillingCity", description="Billing city.")
    website: str | None = Field(default=None, alias="Website", description="Website of the account.")
    phone: str | None = Field(default=None, alias="Phone", description="Phone number of the account.")
    description: str | None = Field(default=None, alias="Description", description="Description of the account.")
    parent_id: str | None = Field(default=None, alias="ParentId", description="Salesforce ID of the parent account.")
    parent: "SalesforceAccountResponseModel | None" = Field(
        default=None, alias="Parent", description="The parent account, if its fields were read ('Parent.Name')."
    )
    owner_id: str | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")
    owner: SalesforceRelatedRecordResponseModel | None = Field(
        default=None, alias="Owner", description="The owner, if its fields were read ('Owner.Name')."
    )
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency of the account (multi-currency orgs only)."
    )
    record_type_id: str | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )
    billing_street: str | None = Field(default=None, alias="BillingStreet", description="Billing street.")
    billing_state: str | None = Field(default=None, alias="BillingState", description="Billing state or province.")
    billing_postal_code: str | None = Field(default=None, alias="BillingPostalCode", description="Billing postal code.")
    shipping_street: str | None = Field(default=None, alias="ShippingStreet", description="Shipping street.")
    shipping_city: str | None = Field(default=None, alias="ShippingCity", description="Shipping city.")
    shipping_state: str | None = Field(default=None, alias="ShippingState", description="Shipping state or province.")
    shipping_postal_code: str | None = Field(
        default=None, alias="ShippingPostalCode", description="Shipping postal code."
    )
    shipping_country: str | None = Field(default=None, alias="ShippingCountry", description="Shipping country.")
    annual_revenue: float | None = Field(default=None, alias="AnnualRevenue", description="Annual revenue.")
    number_of_employees: int | None = Field(default=None, alias="NumberOfEmployees", description="Number of employees.")


# Search criteria of Salesforce.get_accounts() and iter_accounts(). All criteria are alternatives (group "any"):
# an account matches if ANY of them matches.
class SalesforceAccountQueryModel(SalesforceQueryModel):
    """Search criteria for Salesforce accounts - the identifiers are alternatives, country and owner narrow it."""

    OBJECT_TYPE: ClassVar[str] = "Account"
    ORDER_BY: ClassVar[str | None] = "Name"

    account_ids: Annotated[list[SalesforceId] | None, SOQLCondition("Id", group="any")] = Field(
        default=None, description="Salesforce account IDs ('001...')."
    )
    names: Annotated[list[str] | None, SOQLCondition("Name", group="any")] = Field(
        default=None, description="Exact account names (case-insensitive)."
    )
    parent_name: Annotated[str | None, SOQLCondition("Parent.Name", group="any")] = Field(
        default=None, description="The exact name of the parent account: the accounts below it."
    )
    sap_numbers: Annotated[list[str] | None, SOQLCondition("{sap_customer_number}", group="any")] = Field(
        default=None, description="SAP customer numbers. Needs the field map key 'sap_customer_number'."
    )
    name_contains: Annotated[str | None, SOQLCondition("Name", group="any", operator="like")] = Field(
        default=None, description="A text the account name contains (case-insensitive)."
    )
    countries: Annotated[list[str] | None, SOQLCondition("BillingCountry")] = Field(
        default=None,
        description="Billing countries, as the org stores them (ISO codes in most orgs, e.g. ['AT', 'DE']).",
    )
    owner_names: Annotated[list[str] | None, SOQLCondition("Owner.Name")] = Field(
        default=None, description="Full names of the account owner, e.g. ['Jane Doe']."
    )


# Inherits from SalesforceCreateModel: the record of Salesforce.create_account().
class SalesforceAccountModel(SalesforceCreateModel):
    """Data of a new Salesforce account. Fields that are not modelled can be set with their API name."""

    name: str = Field(alias="Name", min_length=1, max_length=255, description="Name of the account.")
    account_number: str | None = Field(
        default=None, alias="AccountNumber", description="Account number (a business number, not the Salesforce ID)."
    )
    type: str | None = Field(
        default="Customer", alias="Type", description="Type, e.g. 'Customer' or 'Prospect'. Defaults to 'Customer'."
    )
    industry: str | None = Field(default=None, alias="Industry", description="Industry of the account.")
    description: str | None = Field(default=None, alias="Description", description="Description of the account.")
    website: str | None = Field(default=None, alias="Website", description="Website of the account.")
    phone: str | None = Field(default=None, alias="Phone", description="Phone number of the account.")
    billing_country: str | None = Field(default=None, alias="BillingCountry", description="Billing country.")
    billing_city: str | None = Field(default=None, alias="BillingCity", description="Billing city.")
    parent_id: SalesforceId | None = Field(
        default=None, alias="ParentId", description="Salesforce ID of the parent account."
    )
    owner_id: SalesforceId | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")
    record_type_id: SalesforceId | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency, e.g. 'EUR' (multi-currency orgs only)."
    )
    billing_street: str | None = Field(default=None, alias="BillingStreet", description="Billing street.")
    billing_state: str | None = Field(default=None, alias="BillingState", description="Billing state or province.")
    billing_postal_code: str | None = Field(default=None, alias="BillingPostalCode", description="Billing postal code.")
    annual_revenue: float | None = Field(default=None, alias="AnnualRevenue", description="Annual revenue.")
    number_of_employees: int | None = Field(default=None, alias="NumberOfEmployees", description="Number of employees.")


# ---------------------------------------------------------------------------
# Products
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. Result of Salesforce.get_pricebook_entries() and iter_pricebook_entries();
# also the price book entries of a product (SalesforceProductResponseModel.pricebook_entries).
class SalesforcePricebookEntryResponseModel(SalesforceResponseModel):
    """The price of a product in one price book and currency (object PricebookEntry)."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the price book entry ('01u...').")
    name: str | None = Field(default=None, alias="Name", description="Name of the entry (the product name).")
    pricebook2_id: str | None = Field(
        default=None, alias="Pricebook2Id", description="Salesforce ID of the price book."
    )
    pricebook2: SalesforceRelatedRecordResponseModel | None = Field(
        default=None, alias="Pricebook2", description="The price book, if its fields were read ('Pricebook2.Name')."
    )
    product2_id: str | None = Field(default=None, alias="Product2Id", description="Salesforce ID of the product.")
    product_code: str | None = Field(default=None, alias="ProductCode", description="Product code (SKU).")
    unit_price: float | None = Field(
        default=None, alias="UnitPrice", description="List price in the currency of the entry (CurrencyIsoCode)."
    )
    is_active: bool | None = Field(default=None, alias="IsActive", description="Whether the entry can be used.")
    use_standard_price: bool | None = Field(
        default=None, alias="UseStandardPrice", description="Whether the entry takes the price of the standard book."
    )
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency of the price (multi-currency orgs only)."
    )


# Search criteria of Salesforce.get_pricebook_entries() and iter_pricebook_entries(). All given criteria must match.
class SalesforcePricebookEntryQueryModel(SalesforceQueryModel):
    """Search criteria for price book entries (the prices of products) - all given criteria must match."""

    OBJECT_TYPE: ClassVar[str] = "PricebookEntry"
    ORDER_BY: ClassVar[str | None] = "ProductCode, Pricebook2.Name, Id"

    product_ids: Annotated[list[SalesforceId] | None, SOQLCondition("Product2Id")] = Field(
        default=None, description="Salesforce product IDs ('01t...')."
    )
    product_codes: Annotated[list[str] | None, SOQLCondition("ProductCode")] = Field(
        default=None, description="Product codes (SKUs)."
    )
    pricebook_ids: Annotated[list[SalesforceId] | None, SOQLCondition("Pricebook2Id")] = Field(
        default=None, description="Salesforce price book IDs ('01s...')."
    )
    pricebook_names: Annotated[list[str] | None, SOQLCondition("Pricebook2.Name")] = Field(
        default=None, description="Exact price book names, e.g. ['Standard Price Book']."
    )
    currencies: Annotated[list[str] | None, SOQLCondition("{currency}", criterion=False)] = Field(
        default=None, description="Currencies, e.g. ['USD', 'EUR']. Needs the field map key 'currency'."
    )
    active_only: Annotated[bool, SOQLFixedCondition("IsActive = true")] = Field(
        default=True, description="Only active entries."
    )


# Inherits from SalesforceResponseModel. Result of Salesforce.get_product(), get_products() and iter_products();
# also the related product of opportunity lines ("Product2.ProductCode").
class SalesforceProductResponseModel(SalesforceResponseModel):
    """A Salesforce product (object Product2) - a SKU.

    The standard fields are typed with their Salesforce names as aliases. The org-specific fields (product
    hierarchy, classification, pricing rules) are typed too, under neutral names (MAPPED_FIELDS): their Salesforce
    names differ from org to org, so the Salesforce class fills them from the record through its field map (the
    validation context {"field_map": ...}). They are excluded from serialization - the record keeps the field
    under its Salesforce name (e.g. "MinimumQuantity__c"), so the JSON shows each value once. Without a field map
    (or if the field was not read) they are None.

    """

    # The org-specific fields: each attribute is named like its field map key (FIELD_MAP_KEYS):
    MAPPED_FIELDS: ClassVar[tuple[str, ...]] = (
        "product_group",
        "product_suite",
        "product_center",
        "product_family",
        "product_line",
        "master_product",
        "reporting_product",
        "submarket",
        "market_domain",
        "product_portfolio",
        "business_network_product_group",
        "product_type",
        "product_type_override",
        "saas_subtype",
        "eula_category",
        "units",
        "third_party_content",
        "special_product_tracking",
        "product_tax_code",
        "gsa_status",
        "renewal_action",
        "corporate_owner",
        "product_manager",
        "maintenance_product",
        "list_price",
        "maximum_sales_discount",
        "minimum_quantity",
        "maximum_quantity",
        "fixed_quantities",
        "product_restrictions",
        "product_specific_terms",
        "renewals_only",
        "common_product",
        "extended_maintenance",
        "legacy_product_code",
        "group_product_sort",
    )

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the product ('01t...').")
    product_code: str | None = Field(default=None, alias="ProductCode", description="Product code (SKU).")
    name: str | None = Field(default=None, alias="Name", description="Name of the product.")
    is_active: bool | None = Field(default=None, alias="IsActive", description="Whether the product can be sold.")
    family: str | None = Field(default=None, alias="Family", description="Product family (standard picklist).")
    description: str | None = Field(default=None, alias="Description", description="Description of the product.")
    type: str | None = Field(default=None, alias="Type", description="Product type (standard picklist).")
    stock_keeping_unit: str | None = Field(
        default=None, alias="StockKeepingUnit", description="Product SKU (standard field; many orgs use ProductCode)."
    )
    quantity_unit_of_measure: str | None = Field(
        default=None, alias="QuantityUnitOfMeasure", description="Unit of measure of the quantity (standard picklist)."
    )
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency of the product (multi-currency orgs only)."
    )
    can_use_revenue_schedule: bool | None = Field(
        default=None, alias="CanUseRevenueSchedule", description="Whether revenue scheduling is enabled."
    )
    revenue_schedule_type: str | None = Field(
        default=None, alias="RevenueScheduleType", description="Revenue schedule type, e.g. 'Repeat' or 'Divide'."
    )
    revenue_installment_period: str | None = Field(
        default=None, alias="RevenueInstallmentPeriod", description="Revenue installment period, e.g. 'Yearly'."
    )
    number_of_revenue_installments: int | None = Field(
        default=None, alias="NumberOfRevenueInstallments", description="Number of revenue installments."
    )
    external_id: str | None = Field(default=None, alias="ExternalId", description="External ID (standard field).")
    display_url: str | None = Field(default=None, alias="DisplayUrl", description="Display URL of the product.")
    is_archived: bool | None = Field(default=None, alias="IsArchived", description="Whether the product is archived.")
    record_type_id: str | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )
    pricebook_entries: list[SalesforcePricebookEntryResponseModel] | None = Field(
        default=None,
        alias="PricebookEntries",
        description=(
            "The prices of the product per price book and currency - only if they were read "
            "(get_product(), get_products() with with_pricebook_entries)."
        ),
    )

    # The org-specific fields (MAPPED_FIELDS), filled from the field map; not serialized (see the class docstring):
    product_group: str | None = Field(default=None, exclude=True, description="P1 group.")
    product_suite: str | None = Field(default=None, exclude=True, description="P2 solution suite.")
    product_center: str | None = Field(default=None, exclude=True, description="P3 center.")
    product_family: str | None = Field(default=None, exclude=True, description="P4 family.")
    product_line: str | None = Field(default=None, exclude=True, description="P5 line.")
    master_product: str | None = Field(default=None, exclude=True, description="P6 master product.")
    reporting_product: str | None = Field(default=None, exclude=True, description="P7 product.")
    submarket: str | None = Field(default=None, exclude=True, description="Submarket.")
    market_domain: str | None = Field(default=None, exclude=True, description="Market domain.")
    product_portfolio: str | None = Field(default=None, exclude=True, description="Product portfolio, e.g. 'ECM'.")
    business_network_product_group: str | None = Field(
        default=None, exclude=True, description="Business Network product group."
    )
    product_type: str | None = Field(default=None, exclude=True, description="Type of product, e.g. 'SaaS'.")
    product_type_override: str | None = Field(default=None, exclude=True, description="Type of product override.")
    saas_subtype: str | None = Field(default=None, exclude=True, description="SaaS subtype, e.g. 'Single Tenant'.")
    eula_category: str | None = Field(default=None, exclude=True, description="EULA category.")
    units: str | None = Field(default=None, exclude=True, description="Unit the product is sold in, e.g. 'AI Unit'.")
    third_party_content: str | None = Field(
        default=None, exclude=True, description="Third-party content, e.g. 'Contains third party'."
    )
    special_product_tracking: str | None = Field(default=None, exclude=True, description="Special product tracking.")
    product_tax_code: str | None = Field(default=None, exclude=True, description="Product tax code, e.g. 'SAAS'.")
    gsa_status: str | None = Field(default=None, exclude=True, description="GSA status.")
    renewal_action: str | None = Field(default=None, exclude=True, description="Renewal action.")
    corporate_owner: str | None = Field(default=None, exclude=True, description="Corporate owner, e.g. 'OpenText'.")
    product_manager: str | None = Field(default=None, exclude=True, description="Name of the product manager.")
    maintenance_product: str | None = Field(
        default=None, exclude=True, description="The maintenance or license counterpart (as mapped, e.g. its code)."
    )
    list_price: float | None = Field(
        default=None, exclude=True, description="List price in the currency of the product (currency_iso_code)."
    )
    maximum_sales_discount: float | None = Field(
        default=None, exclude=True, description="Maximum sales discount in percent."
    )
    minimum_quantity: float | None = Field(default=None, exclude=True, description="Minimum order quantity.")
    maximum_quantity: float | None = Field(default=None, exclude=True, description="Maximum order quantity.")
    fixed_quantities: str | None = Field(default=None, exclude=True, description="Fixed quantities.")
    product_restrictions: list[str] | None = Field(
        default=None, exclude=True, description="Sales restrictions, e.g. ['Product Manager Approval']."
    )
    product_specific_terms: str | None = Field(default=None, exclude=True, description="Product-specific terms.")
    renewals_only: bool | None = Field(default=None, exclude=True, description="Only sold on renewals.")
    common_product: bool | None = Field(default=None, exclude=True, description="Common product.")
    extended_maintenance: bool | None = Field(default=None, exclude=True, description="Extended maintenance product.")
    legacy_product_code: str | None = Field(default=None, exclude=True, description="Legacy product code.")
    group_product_sort: float | None = Field(default=None, exclude=True, description="Sort position in its group.")

    @model_validator(mode="after")
    def fill_mapped_fields(self, info: ValidationInfo) -> Self:
        """Fill the org-specific fields (MAPPED_FIELDS) from the record through the field map of the context.

        The Salesforce class validates its records with the context {"field_map": <its field map>}; a mapped
        field that the record carries (under its Salesforce name, also through a relationship path such as
        "Product_Manager__r.Name") is converted to the type of the attribute. A multi-select picklist (a text
        like "A;B") becomes a list. Values given directly under the attribute name are kept.

        Args:
            info (ValidationInfo):
                The validation context - without a field map nothing is filled.

        Returns:
            Self:
                The product with the mapped fields filled.

        """

        field_map = info.context.get("field_map") if isinstance(info.context, dict) else None
        if not field_map:
            return self

        for attribute in self.MAPPED_FIELDS:
            path = field_map.get(attribute)
            if not path or getattr(self, attribute) is not None:
                continue
            value = self.get_field(path)
            if value is None:
                continue
            field_info = type(self).model_fields[attribute]
            if isinstance(value, str) and list in (
                field_info.annotation,
                *map(get_origin, get_args(field_info.annotation)),
            ):
                value = [item for item in value.split(";") if item]
            try:
                setattr(self, attribute, TypeAdapter(field_info.annotation).validate_python(value))
            except ValueError:
                continue  # a value of an unexpected type stays available under its Salesforce name

        return self

    # end method definition


# Search criteria of Salesforce.get_products() and iter_products(). All given criteria must match (group "all").
class SalesforceProductQueryModel(SalesforceQueryModel):
    """Search criteria for Salesforce products (SKUs) - all given criteria must match."""

    OBJECT_TYPE: ClassVar[str] = "Product2"
    ORDER_BY: ClassVar[str | None] = "ProductCode"

    product_ids: Annotated[list[SalesforceId] | None, SOQLCondition("Id")] = Field(
        default=None, description="Salesforce product IDs ('01t...')."
    )
    product_codes: Annotated[list[str] | None, SOQLCondition("ProductCode")] = Field(
        default=None, description="Product codes (SKUs)."
    )
    master_products: Annotated[list[str] | None, SOQLCondition("{master_product}")] = Field(
        default=None, description="P6 master products. Needs the field map key 'master_product'."
    )
    product_suites: Annotated[list[str] | None, SOQLCondition("{product_suite}")] = Field(
        default=None, description="P2 solution suites. Needs the field map key 'product_suite'."
    )
    name_contains: Annotated[str | None, SOQLCondition("Name", operator="like")] = Field(
        default=None, description="A text the product name contains (case-insensitive)."
    )
    active_only: Annotated[bool, SOQLFixedCondition("IsActive = true")] = Field(
        default=True, description="Only active products."
    )
    with_pricebook_entries: bool = Field(
        default=False,
        description=(
            "Also read the active price book entries of the products (list price per price book and currency) "
            "into pricebook_entries - one more request per 500 products. get_products() only."
        ),
    )


# Inherits from SalesforceCreateModel: the record of Salesforce.create_product().
class SalesforceProductModel(SalesforceCreateModel):
    """Data of a new Salesforce product (Product2). Fields that are not modelled can be set with their API name."""

    name: str = Field(alias="Name", min_length=1, max_length=255, description="Name of the product.")
    product_code: str | None = Field(default=None, alias="ProductCode", description="Product code (SKU).")
    description: str | None = Field(default=None, alias="Description", description="Description of the product.")
    family: str | None = Field(default=None, alias="Family", description="Product family (standard picklist).")
    is_active: bool | None = Field(default=None, alias="IsActive", description="Whether the product can be sold.")
    record_type_id: SalesforceId | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency, e.g. 'EUR' (multi-currency orgs only)."
    )


# ---------------------------------------------------------------------------
# Opportunities
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. Result of Salesforce.get_opportunity(), get_opportunities() and
# iter_opportunities(); also the related opportunity of opportunity lines ("Opportunity.Name").
class SalesforceOpportunityResponseModel(SalesforceResponseModel):
    """A Salesforce opportunity (object Opportunity) - a deal."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the opportunity ('006...').")
    name: str | None = Field(default=None, alias="Name", description="Name of the opportunity.")
    account_id: str | None = Field(default=None, alias="AccountId", description="Salesforce ID of the account.")
    account: SalesforceAccountResponseModel | None = Field(
        default=None, alias="Account", description="The account, if its fields were read ('Account.Name')."
    )
    owner_id: str | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")
    owner: SalesforceRelatedRecordResponseModel | None = Field(
        default=None, alias="Owner", description="The owner, if its fields were read ('Owner.Name')."
    )
    stage_name: str | None = Field(default=None, alias="StageName", description="Sales stage.")
    forecast_category_name: str | None = Field(
        default=None,
        alias="ForecastCategoryName",
        description="Forecast category, e.g. 'Pipeline', 'Best Case', 'Commit', 'Closed' or 'Omitted'.",
    )
    close_date: date | None = Field(default=None, alias="CloseDate", description="(Expected) close date.")
    is_closed: bool | None = Field(default=None, alias="IsClosed", description="Whether the opportunity is closed.")
    is_won: bool | None = Field(default=None, alias="IsWon", description="Whether the opportunity is won.")
    type: str | None = Field(default=None, alias="Type", description="Type, e.g. 'New Business'.")
    amount: float | None = Field(
        default=None, alias="Amount", description="Amount in the currency of the opportunity (CurrencyIsoCode)."
    )
    probability: float | None = Field(default=None, alias="Probability", description="Probability in percent.")
    lead_source: str | None = Field(default=None, alias="LeadSource", description="Source of the opportunity.")
    description: str | None = Field(default=None, alias="Description", description="Description.")
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency of the amounts (multi-currency orgs only)."
    )
    record_type_id: str | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )
    pricebook2_id: str | None = Field(
        default=None, alias="Pricebook2Id", description="Salesforce ID of the price book of the lines."
    )
    next_step: str | None = Field(default=None, alias="NextStep", description="Next step.")
    expected_revenue: float | None = Field(
        default=None, alias="ExpectedRevenue", description="Amount times probability."
    )
    fiscal_year: int | None = Field(default=None, alias="FiscalYear", description="Fiscal year of the close date.")
    fiscal_quarter: int | None = Field(
        default=None, alias="FiscalQuarter", description="Fiscal quarter of the close date (1-4)."
    )
    campaign_id: str | None = Field(
        default=None, alias="CampaignId", description="Salesforce ID of the primary campaign."
    )


def _validate_opportunity_scope(
    open_only: bool,
    closed_only: bool,
    won_only: bool,
    lost_only: bool,
    close_date_from: date | None,
    close_date_to: date | None,
) -> None:
    if open_only and (closed_only or lost_only):
        message = "open_only cannot be combined with closed_only or lost_only"
        raise ValueError(message)
    if won_only and lost_only:
        message = "won_only cannot be combined with lost_only"
        raise ValueError(message)
    if close_date_from and close_date_to and close_date_from > close_date_to:
        message = "close_date_from must not be after close_date_to"
        raise ValueError(message)


# Search criteria of Salesforce.get_opportunities() and iter_opportunities(). The account identifiers are
# alternatives (group "any"), the opportunity IDs must match (group "all").
class SalesforceOpportunityQueryModel(SalesforceQueryModel):
    """Search criteria for Salesforce opportunities - the account identifiers are alternatives (any match counts).

    A customer's opportunities often sit on duplicate accounts that carry neither the Salesforce ID nor the SAP
    number, so the account name catches them.

    """

    OBJECT_TYPE: ClassVar[str] = "Opportunity"
    SORT_PROPERTIES: ClassVar[dict[str, str]] = {
        "close_date": "CloseDate {direction}, Id {direction}",
        "created_date": "CreatedDate {direction}, Id {direction}",
        "last_modified_date": "LastModifiedDate {direction}, Id {direction}",
    }

    opportunity_ids: Annotated[list[SalesforceId] | None, SOQLCondition("Id")] = Field(
        default=None, description="Salesforce opportunity IDs ('006...'): only these opportunities."
    )
    account_ids: Annotated[list[SalesforceId] | None, SOQLCondition("AccountId", group="any")] = Field(
        default=None, description="Salesforce account IDs ('001...')."
    )
    account_names: Annotated[list[str] | None, SOQLCondition("Account.Name", group="any")] = Field(
        default=None, description="Exact account names (case-insensitive)."
    )
    account_name_contains: Annotated[str | None, SOQLCondition("Account.Name", group="any", operator="like")] = Field(
        default=None,
        min_length=3,
        description=(
            "A text the account name contains (case-insensitive, at least 3 characters) - catches all accounts "
            "of a customer, e.g. 'Burgenland'."
        ),
    )
    name_contains: Annotated[str | None, SOQLCondition("Name", operator="like")] = Field(
        default=None, description="A text the opportunity name contains (case-insensitive)."
    )
    sap_numbers: Annotated[list[str] | None, SOQLCondition("Account.{sap_customer_number}", group="any")] = Field(
        default=None, description="SAP customer numbers of the accounts. Needs the field map key 'sap_customer_number'."
    )
    open_only: Annotated[bool, SOQLFixedCondition("IsClosed = false")] = Field(
        default=False, description="Only open opportunities."
    )
    closed_within_months: Annotated[
        int | None, SOQLFixedCondition("IsClosed = false OR CloseDate >= LAST_N_MONTHS:{value}")
    ] = Field(
        default=None,
        ge=1,
        description="Open opportunities plus those closed in the last N months. None = all. Ignored with open_only.",
    )
    won_only: Annotated[bool, SOQLFixedCondition("IsWon = true")] = Field(
        default=False, description="Only won opportunities."
    )
    closed_only: Annotated[bool, SOQLFixedCondition("IsClosed = true")] = Field(
        default=False, description="Only closed opportunities, won or lost."
    )
    lost_only: Annotated[bool, SOQLFixedCondition("IsClosed = true AND IsWon = false")] = Field(
        default=False, description="Only closed opportunities that were not won."
    )
    close_date_from: Annotated[date | None, SOQLFixedCondition("CloseDate >= {value}")] = Field(
        default=None, description="Earliest close date, inclusive."
    )
    close_date_to: Annotated[date | None, SOQLFixedCondition("CloseDate <= {value}")] = Field(
        default=None, description="Latest close date, inclusive."
    )
    record_type_names: Annotated[list[str] | None, SOQLCondition("RecordType.Name", criterion=False)] = Field(
        default=None, description="Current opportunity record type names."
    )
    previous_record_types: Annotated[list[str] | None, SOQLCondition("{previous_record_type}", criterion=False)] = (
        Field(default=None, description="Previous record types. Needs the field map key 'previous_record_type'.")
    )
    with_product_suites: Annotated[list[str] | None, SOQLProductSubquery("Product2.{product_suite}")] = Field(
        default=None, description="At least one line has a product in one of these suites."
    )
    with_master_products: Annotated[list[str] | None, SOQLProductSubquery("Product2.{master_product}")] = Field(
        default=None, description="At least one line has one of these master products."
    )
    without_product_suites: Annotated[
        list[str] | None, SOQLProductSubquery("Product2.{product_suite}", criterion=False, exclude=True)
    ] = Field(default=None, description="No line has a product in any of these suites.")
    without_master_products: Annotated[
        list[str] | None, SOQLProductSubquery("Product2.{master_product}", criterion=False, exclude=True)
    ] = Field(default=None, description="No line has any of these master products.")
    countries: Annotated[list[str] | None, SOQLCondition("Account.BillingCountry")] = Field(
        default=None,
        description=(
            "Billing countries of the account, as the org stores them (ISO codes in most orgs, e.g. ['AT', 'DE'])."
        ),
    )
    geographies: Annotated[list[str] | None, SOQLCondition("{sales_geography}")] = Field(
        default=None,
        description=(
            "Sales geographies of the opportunity, e.g. ['Americas']. Needs the field map key 'sales_geography'."
        ),
    )
    markets: Annotated[list[str] | None, SOQLCondition("{sales_market}")] = Field(
        default=None,
        description="Sales markets of the opportunity, e.g. ['US East']. Needs the field map key 'sales_market'.",
    )
    sub_markets: Annotated[list[str] | None, SOQLCondition("{sales_sub_market}")] = Field(
        default=None,
        description=(
            "Sales sub-markets of the opportunity, e.g. ['ALPS']. Needs the field map key 'sales_sub_market'."
        ),
    )
    sales_teams: Annotated[list[str] | None, SOQLCondition("{sales_team}")] = Field(
        default=None, description="Sales teams of the opportunity. Needs the field map key 'sales_team'."
    )
    owner_names: Annotated[list[str] | None, SOQLCondition("Owner.Name")] = Field(
        default=None,
        description=("Full names of the opportunity owner - the Client Executive (sales rep), e.g. ['Jane Doe']."),
    )
    sort_by: Literal["close_date", "created_date", "last_modified_date"] = Field(
        default="close_date", description="Sort criterion."
    )
    sort_direction: Literal["asc", "desc"] = Field(default="desc", description="Sort direction, desc = newest first.")

    @model_validator(mode="after")
    def drop_closed_window_if_open_only(self) -> Self:
        """Ignore closed_within_months with open_only - closed opportunities are excluded anyway."""

        if self.open_only:
            self.closed_within_months = None

        _validate_opportunity_scope(
            self.open_only, self.closed_only, self.won_only, self.lost_only, self.close_date_from, self.close_date_to
        )
        return self

    # end method definition


# Inherits from SalesforceCreateModel: the record of Salesforce.create_opportunity().
class SalesforceOpportunityModel(SalesforceCreateModel):
    """Data of a new Salesforce opportunity. Fields that are not modelled can be set with their API name."""

    name: str = Field(alias="Name", min_length=1, max_length=120, description="Name of the opportunity.")
    stage_name: str = Field(
        alias="StageName",
        min_length=1,
        description="Sales stage - a value of the org's stage picklist, e.g. 'Prospecting' or 'Closed Won'.",
    )
    close_date: date = Field(alias="CloseDate", description="(Expected) close date.")
    account_id: SalesforceId | None = Field(
        default=None, alias="AccountId", description="Salesforce ID of the account."
    )
    amount: float | None = Field(default=None, alias="Amount", description="Amount (expected revenue).")
    type: str | None = Field(default=None, alias="Type", description="Type, e.g. 'New Business'.")
    probability: float | None = Field(
        default=None, alias="Probability", ge=0, le=100, description="Probability in percent."
    )
    lead_source: str | None = Field(default=None, alias="LeadSource", description="Source of the opportunity.")
    description: str | None = Field(default=None, alias="Description", description="Description.")
    owner_id: SalesforceId | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")
    record_type_id: SalesforceId | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency, e.g. 'EUR' (multi-currency orgs only)."
    )
    pricebook2_id: SalesforceId | None = Field(
        default=None, alias="Pricebook2Id", description="Salesforce ID of the price book of the lines."
    )
    next_step: str | None = Field(default=None, alias="NextStep", description="Next step.")
    campaign_id: SalesforceId | None = Field(
        default=None, alias="CampaignId", description="Salesforce ID of the primary campaign."
    )


# ---------------------------------------------------------------------------
# Opportunity lines
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. Result of Salesforce.get_opportunity_lines() and iter_opportunity_lines().
class SalesforceOpportunityLineResponseModel(SalesforceResponseModel):
    """A product line of an opportunity (object OpportunityLineItem) - the right level for product questions."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the line ('00k...').")
    opportunity_id: str | None = Field(
        default=None, alias="OpportunityId", description="Salesforce ID of the opportunity."
    )
    opportunity: SalesforceOpportunityResponseModel | None = Field(
        default=None, alias="Opportunity", description="The opportunity, if its fields were read ('Opportunity.Name')."
    )
    product2_id: str | None = Field(default=None, alias="Product2Id", description="Salesforce ID of the product.")
    product2: SalesforceProductResponseModel | None = Field(
        default=None, alias="Product2", description="The product, if its fields were read ('Product2.ProductCode')."
    )
    product_code: str | None = Field(default=None, alias="ProductCode", description="Product code (SKU).")
    name: str | None = Field(default=None, alias="Name", description="Name of the line.")
    quantity: float | None = Field(default=None, alias="Quantity", description="Quantity.")
    unit_price: float | None = Field(default=None, alias="UnitPrice", description="Sales price per unit.")
    list_price: float | None = Field(default=None, alias="ListPrice", description="List price per unit.")
    total_price: float | None = Field(
        default=None, alias="TotalPrice", description="Total price in the currency of the line (CurrencyIsoCode)."
    )
    description: str | None = Field(default=None, alias="Description", description="Description of the line.")
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency of the amounts (multi-currency orgs only)."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )
    pricebook_entry_id: str | None = Field(
        default=None, alias="PricebookEntryId", description="Salesforce ID of the price book entry."
    )
    service_date: date | None = Field(default=None, alias="ServiceDate", description="Service date.")
    discount: float | None = Field(default=None, alias="Discount", description="Discount in percent.")


# Search criteria of Salesforce.get_opportunity_lines() and iter_opportunity_lines(). All given criteria must
# match (group "all").
class SalesforceOpportunityLineQueryModel(SalesforceQueryModel):
    """Search criteria for the product lines of opportunities - all given criteria must match."""

    OBJECT_TYPE: ClassVar[str] = "OpportunityLineItem"
    SORT_PROPERTIES: ClassVar[dict[str, str]] = {
        "opportunity_created_date": "Opportunity.CreatedDate {direction}, Id {direction}",
        "opportunity_close_date": "Opportunity.CloseDate {direction}, Id {direction}",
        "created_date": "CreatedDate {direction}, Id {direction}",
    }

    opportunity_ids: Annotated[list[SalesforceId] | None, SOQLCondition("OpportunityId")] = Field(
        default=None, description="Salesforce opportunity IDs ('006...')."
    )
    product_codes: Annotated[list[str] | None, SOQLCondition("Product2.ProductCode")] = Field(
        default=None, description="Product codes (SKUs)."
    )
    product_suites: Annotated[list[str] | None, SOQLCondition("Product2.{product_suite}")] = Field(
        default=None,
        description=(
            "P2 solution suites of the product, e.g. 'Content Management'. Needs the field map key 'product_suite'."
        ),
    )
    master_products: Annotated[list[str] | None, SOQLCondition("Product2.{master_product}")] = Field(
        default=None,
        description=(
            "P6 master products of the product, e.g. 'Content Aviator'. Needs the field map key 'master_product'."
        ),
    )
    charged_only: Annotated[bool, SOQLFixedCondition("TotalPrice > 0")] = Field(
        default=False, description="Only lines with a price above zero (no free trials or POCs)."
    )
    open_only: Annotated[bool, SOQLFixedCondition("Opportunity.IsClosed = false")] = Field(
        default=False, description="Only lines on open opportunities."
    )
    closed_only: Annotated[bool, SOQLFixedCondition("Opportunity.IsClosed = true")] = Field(
        default=False, description="Only lines on closed opportunities, won or lost."
    )
    won_only: Annotated[bool, SOQLFixedCondition("Opportunity.IsWon = true")] = Field(
        default=False, description="Only lines on won opportunities."
    )
    lost_only: Annotated[bool, SOQLFixedCondition("Opportunity.IsClosed = true AND Opportunity.IsWon = false")] = Field(
        default=False, description="Only lines on closed opportunities that were not won."
    )
    close_date_from: Annotated[date | None, SOQLFixedCondition("Opportunity.CloseDate >= {value}")] = Field(
        default=None, description="Earliest opportunity close date, inclusive."
    )
    close_date_to: Annotated[date | None, SOQLFixedCondition("Opportunity.CloseDate <= {value}")] = Field(
        default=None, description="Latest opportunity close date, inclusive."
    )
    record_type_names: Annotated[list[str] | None, SOQLCondition("Opportunity.RecordType.Name", criterion=False)] = (
        Field(default=None, description="Current opportunity record type names.")
    )
    previous_record_types: Annotated[
        list[str] | None, SOQLCondition("Opportunity.{previous_record_type}", criterion=False)
    ] = Field(
        default=None, description="Previous opportunity record types. Needs the field map key 'previous_record_type'."
    )
    countries: Annotated[list[str] | None, SOQLCondition("Opportunity.Account.BillingCountry")] = Field(
        default=None,
        description=(
            "Billing countries of the account of the line, as the org stores them (ISO codes in most orgs, "
            "e.g. ['AT', 'DE'])."
        ),
    )
    geographies: Annotated[list[str] | None, SOQLCondition("Opportunity.{sales_geography}")] = Field(
        default=None,
        description=(
            "Sales geographies of the opportunity of the line, e.g. ['Americas']. Needs the field map key "
            "'sales_geography'."
        ),
    )
    markets: Annotated[list[str] | None, SOQLCondition("Opportunity.{sales_market}")] = Field(
        default=None,
        description="Sales markets of the opportunity of the line, e.g. ['US East']. Needs the field map key 'sales_market'.",
    )
    sub_markets: Annotated[list[str] | None, SOQLCondition("Opportunity.{sales_sub_market}")] = Field(
        default=None,
        description=(
            "Sales sub-markets of the opportunity of the line, e.g. ['ALPS']. Needs the field map key 'sales_sub_market'."
        ),
    )
    sales_teams: Annotated[list[str] | None, SOQLCondition("Opportunity.{sales_team}")] = Field(
        default=None, description="Sales teams of the opportunity of the line. Needs the field map key 'sales_team'."
    )
    owner_names: Annotated[list[str] | None, SOQLCondition("Opportunity.Owner.Name")] = Field(
        default=None,
        description=(
            "Full names of the opportunity owner of the line - the Client Executive (sales rep), e.g. ['Jane Doe']."
        ),
    )
    sort_by: Literal["opportunity_created_date", "opportunity_close_date", "created_date"] | None = Field(
        default=None, description="Sort criterion - None = Salesforce's order."
    )
    sort_direction: Literal["asc", "desc"] = Field(default="desc", description="Sort direction, desc = newest first.")

    @model_validator(mode="after")
    def validate_opportunity_scope(self) -> Self:
        """Reject contradictory status and date filters."""
        _validate_opportunity_scope(
            self.open_only, self.closed_only, self.won_only, self.lost_only, self.close_date_from, self.close_date_to
        )
        return self


# ---------------------------------------------------------------------------
# Contacts
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. Result of Salesforce.get_contact(), get_contacts() and iter_contacts().
# Contacts are personal data: keep only what is needed.
class SalesforceContactResponseModel(SalesforceResponseModel):
    """A Salesforce contact (object Contact) - a person at an account. Personal data: keep only what is needed."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the contact ('003...').")
    name: str | None = Field(default=None, alias="Name", description="Full name.")
    first_name: str | None = Field(default=None, alias="FirstName", description="First name.")
    last_name: str | None = Field(default=None, alias="LastName", description="Last name.")
    title: str | None = Field(default=None, alias="Title", description="Job title.")
    email: str | None = Field(default=None, alias="Email", description="Email address.")
    phone: str | None = Field(default=None, alias="Phone", description="Phone number.")
    account_id: str | None = Field(default=None, alias="AccountId", description="Salesforce ID of the account.")
    account: SalesforceAccountResponseModel | None = Field(
        default=None, alias="Account", description="The account, if its fields were read ('Account.Name')."
    )
    owner_id: str | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")
    record_type_id: str | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )
    mobile_phone: str | None = Field(default=None, alias="MobilePhone", description="Mobile phone number.")
    department: str | None = Field(default=None, alias="Department", description="Department.")
    mailing_street: str | None = Field(default=None, alias="MailingStreet", description="Mailing street.")
    mailing_city: str | None = Field(default=None, alias="MailingCity", description="Mailing city.")
    mailing_state: str | None = Field(default=None, alias="MailingState", description="Mailing state or province.")
    mailing_postal_code: str | None = Field(default=None, alias="MailingPostalCode", description="Mailing postal code.")
    mailing_country: str | None = Field(default=None, alias="MailingCountry", description="Mailing country.")


# Search criteria of Salesforce.get_contacts() and iter_contacts(). The accounts are alternatives (group "any"),
# name_contains narrows the result (group "all").
class SalesforceContactQueryModel(SalesforceQueryModel):
    """Search criteria for Salesforce contacts - the accounts are alternatives, name_contains narrows the result."""

    OBJECT_TYPE: ClassVar[str] = "Contact"
    ORDER_BY: ClassVar[str | None] = "Name"

    account_ids: Annotated[list[SalesforceId] | None, SOQLCondition("AccountId", group="any")] = Field(
        default=None, description="Salesforce account IDs ('001...')."
    )
    account_names: Annotated[list[str] | None, SOQLCondition("Account.Name", group="any")] = Field(
        default=None, description="Exact account names (case-insensitive)."
    )
    account_name_contains: Annotated[str | None, SOQLCondition("Account.Name", group="any", operator="like")] = Field(
        default=None,
        min_length=3,
        description=(
            "A text the account name contains (case-insensitive, at least 3 characters) - catches all accounts "
            "of a customer, e.g. 'Burgenland'."
        ),
    )
    name_contains: Annotated[str | None, SOQLCondition("Name", operator="like")] = Field(
        default=None, description="A text the contact name contains (case-insensitive)."
    )


# Inherits from SalesforceCreateModel: the record of Salesforce.create_contact().
class SalesforceContactModel(SalesforceCreateModel):
    """Data of a new Salesforce contact. Fields that are not modelled can be set with their API name."""

    last_name: str = Field(alias="LastName", min_length=1, max_length=80, description="Last name.")
    first_name: str | None = Field(default=None, alias="FirstName", max_length=40, description="First name.")
    salutation: str | None = Field(default=None, alias="Salutation", description="Salutation, e.g. 'Mr.' or 'Ms.'.")
    title: str | None = Field(default=None, alias="Title", description="Job title.")
    department: str | None = Field(default=None, alias="Department", description="Department.")
    email: str | None = Field(default=None, alias="Email", description="Email address.")
    phone: str | None = Field(default=None, alias="Phone", description="Phone number.")
    mobile_phone: str | None = Field(default=None, alias="MobilePhone", description="Mobile phone number.")
    account_id: SalesforceId | None = Field(
        default=None, alias="AccountId", description="Salesforce ID of the account."
    )
    mailing_street: str | None = Field(default=None, alias="MailingStreet", description="Mailing street.")
    mailing_city: str | None = Field(default=None, alias="MailingCity", description="Mailing city.")
    mailing_state: str | None = Field(default=None, alias="MailingState", description="Mailing state or province.")
    mailing_postal_code: str | None = Field(default=None, alias="MailingPostalCode", description="Mailing postal code.")
    mailing_country: str | None = Field(default=None, alias="MailingCountry", description="Mailing country.")
    description: str | None = Field(default=None, alias="Description", description="Description of the contact.")
    owner_id: SalesforceId | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")
    record_type_id: SalesforceId | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency, e.g. 'EUR' (multi-currency orgs only)."
    )


# ---------------------------------------------------------------------------
# Cases
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. Result of Salesforce.get_case(), get_cases() and iter_cases().
class SalesforceCaseResponseModel(SalesforceResponseModel):
    """A Salesforce case (standard object Case) - a customer issue."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the case ('500...').")
    case_number: str | None = Field(default=None, alias="CaseNumber", description="Case number.")
    subject: str | None = Field(default=None, alias="Subject", description="Subject (title) of the case.")
    status: str | None = Field(default=None, alias="Status", description="Status, e.g. 'New' or 'Escalated'.")
    priority: str | None = Field(default=None, alias="Priority", description="Priority, e.g. 'High'.")
    origin: str | None = Field(default=None, alias="Origin", description="Origin, e.g. 'Email', 'Phone' or 'Web'.")
    type: str | None = Field(default=None, alias="Type", description="Type of the case.")
    reason: str | None = Field(default=None, alias="Reason", description="Reason of the case.")
    is_closed: bool | None = Field(default=None, alias="IsClosed", description="Whether the case is closed.")
    closed_date: datetime | None = Field(default=None, alias="ClosedDate", description="Time the case was closed.")
    account_id: str | None = Field(default=None, alias="AccountId", description="Salesforce ID of the account.")
    account: SalesforceAccountResponseModel | None = Field(
        default=None, alias="Account", description="The account, if its fields were read ('Account.Name')."
    )
    contact_id: str | None = Field(default=None, alias="ContactId", description="Salesforce ID of the contact.")
    owner_id: str | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")
    owner: SalesforceRelatedRecordResponseModel | None = Field(
        default=None, alias="Owner", description="The owner, if its fields were read ('Owner.Name')."
    )
    description: str | None = Field(default=None, alias="Description", description="Description of the case.")
    record_type_id: str | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )
    parent_id: str | None = Field(default=None, alias="ParentId", description="Salesforce ID of the parent case.")
    is_escalated: bool | None = Field(default=None, alias="IsEscalated", description="Whether the case is escalated.")


# Search criteria of Salesforce.get_cases() and iter_cases(). The criteria are alternatives (group "any").
class SalesforceCaseQueryModel(SalesforceQueryModel):
    """Search criteria for Salesforce cases - the criteria are alternatives (any match counts)."""

    OBJECT_TYPE: ClassVar[str] = "Case"
    ORDER_BY: ClassVar[str | None] = "CreatedDate DESC"

    account_ids: Annotated[list[SalesforceId] | None, SOQLCondition("AccountId", group="any")] = Field(
        default=None, description="Salesforce account IDs ('001...')."
    )
    account_names: Annotated[list[str] | None, SOQLCondition("Account.Name", group="any")] = Field(
        default=None, description="Exact account names (case-insensitive)."
    )
    account_name_contains: Annotated[str | None, SOQLCondition("Account.Name", group="any", operator="like")] = Field(
        default=None,
        min_length=3,
        description=(
            "A text the account name contains (case-insensitive, at least 3 characters) - catches all accounts "
            "of a customer, e.g. 'Burgenland'."
        ),
    )
    case_numbers: Annotated[list[str] | None, SOQLCondition("CaseNumber", group="any")] = Field(
        default=None, description="Case numbers."
    )
    open_only: Annotated[bool, SOQLFixedCondition("IsClosed = false")] = Field(
        default=False, description="Only open cases."
    )


# Inherits from SalesforceCreateModel: the record of Salesforce.create_case(). The case number is assigned by
# Salesforce.
class SalesforceCaseModel(SalesforceCreateModel):
    """Data of a new Salesforce case. Fields that are not modelled can be set with their API name."""

    subject: str = Field(alias="Subject", min_length=1, max_length=255, description="Subject (title) of the case.")
    description: str | None = Field(default=None, alias="Description", description="Description of the case.")
    status: str = Field(default="New", alias="Status", description="Status, e.g. 'New', 'On Hold' or 'Escalated'.")
    priority: str | None = Field(
        default=None, alias="Priority", description="Priority, e.g. 'High', 'Medium' or 'Low'."
    )
    origin: str | None = Field(default=None, alias="Origin", description="Origin, e.g. 'Email', 'Phone' or 'Web'.")
    type: str | None = Field(default=None, alias="Type", description="Type of the case.")
    reason: str | None = Field(default=None, alias="Reason", description="Reason of the case.")
    account_id: SalesforceId | None = Field(
        default=None, alias="AccountId", description="Salesforce ID of the account."
    )
    contact_id: SalesforceId | None = Field(
        default=None, alias="ContactId", description="Salesforce ID of the contact."
    )
    asset_id: SalesforceId | None = Field(default=None, alias="AssetId", description="Salesforce ID of the asset.")
    product_id: SalesforceId | None = Field(
        default=None, alias="ProductId", description="Salesforce ID of the product."
    )
    owner_id: SalesforceId | None = Field(
        default=None, alias="OwnerId", description="Salesforce ID of the owner (user or queue)."
    )
    record_type_id: SalesforceId | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency, e.g. 'EUR' (multi-currency orgs only)."
    )


# ---------------------------------------------------------------------------
# Contracts
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. Result of Salesforce.get_contract(), get_contracts() and iter_contracts().
class SalesforceContractResponseModel(SalesforceResponseModel):
    """A Salesforce contract (standard object Contract) - an agreement with an account."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the contract ('800...').")
    contract_number: str | None = Field(default=None, alias="ContractNumber", description="Contract number.")
    account_id: str | None = Field(default=None, alias="AccountId", description="Salesforce ID of the account.")
    account: SalesforceAccountResponseModel | None = Field(
        default=None, alias="Account", description="The account, if its fields were read ('Account.Name')."
    )
    status: str | None = Field(
        default=None, alias="Status", description="Status, e.g. 'Draft', 'In Approval Process' or 'Activated'."
    )
    start_date: date | None = Field(default=None, alias="StartDate", description="Start of the contract.")
    end_date: date | None = Field(default=None, alias="EndDate", description="End of the contract.")
    contract_term: int | None = Field(default=None, alias="ContractTerm", description="Term in months.")
    activated_date: datetime | None = Field(
        default=None, alias="ActivatedDate", description="Time the contract was activated."
    )
    customer_signed_date: date | None = Field(
        default=None, alias="CustomerSignedDate", description="Date the customer signed."
    )
    owner_id: str | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")
    owner: SalesforceRelatedRecordResponseModel | None = Field(
        default=None, alias="Owner", description="The owner, if its fields were read ('Owner.Name')."
    )
    description: str | None = Field(default=None, alias="Description", description="Description of the contract.")
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency of the contract (multi-currency orgs only)."
    )
    record_type_id: str | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )


# Search criteria of Salesforce.get_contracts() and iter_contracts(). The identifiers are alternatives (group
# "any"), the statuses narrow the result (group "all").
class SalesforceContractQueryModel(SalesforceQueryModel):
    """Search criteria for Salesforce contracts - the identifiers are alternatives, statuses narrow the result."""

    OBJECT_TYPE: ClassVar[str] = "Contract"
    ORDER_BY: ClassVar[str | None] = "StartDate DESC NULLS LAST, ContractNumber"

    contract_ids: Annotated[list[SalesforceId] | None, SOQLCondition("Id", group="any")] = Field(
        default=None, description="Salesforce contract IDs ('800...')."
    )
    contract_numbers: Annotated[list[str] | None, SOQLCondition("ContractNumber", group="any")] = Field(
        default=None, description="Contract numbers."
    )
    account_ids: Annotated[list[SalesforceId] | None, SOQLCondition("AccountId", group="any")] = Field(
        default=None, description="Salesforce account IDs ('001...')."
    )
    account_names: Annotated[list[str] | None, SOQLCondition("Account.Name", group="any")] = Field(
        default=None, description="Exact account names (case-insensitive)."
    )
    account_name_contains: Annotated[str | None, SOQLCondition("Account.Name", group="any", operator="like")] = Field(
        default=None,
        min_length=3,
        description=(
            "A text the account name contains (case-insensitive, at least 3 characters) - catches all accounts "
            "of a customer, e.g. 'Burgenland'."
        ),
    )
    statuses: Annotated[list[str] | None, SOQLCondition("Status", criterion=False)] = Field(
        default=None, description="Only contracts with one of these statuses, e.g. ['Activated']."
    )
    active_on: Annotated[
        date | None, SOQLFixedCondition("StartDate <= {value} AND (EndDate = null OR EndDate >= {value})")
    ] = Field(
        default=None, description="Only contracts that run on this date (start on or before, end on or after it)."
    )


# Inherits from SalesforceCreateModel: the record of Salesforce.create_contract(). Salesforce calculates the end
# date from the start date and the term.
class SalesforceContractModel(SalesforceCreateModel):
    """Data of a new Salesforce contract. Fields that are not modelled can be set with their API name."""

    account_id: SalesforceId = Field(alias="AccountId", description="Salesforce ID of the account.")
    start_date: date | None = Field(default=None, alias="StartDate", description="Start of the contract.")
    contract_term: int | None = Field(
        default=None, alias="ContractTerm", ge=1, description="Term in months, e.g. 48 for four years."
    )
    status: str = Field(
        default="Draft",
        alias="Status",
        description="Status, e.g. 'Draft' or 'In Approval Process'. Defaults to 'Draft'.",
    )
    description: str | None = Field(default=None, alias="Description", description="Description of the contract.")
    owner_id: SalesforceId | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")
    record_type_id: SalesforceId | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency, e.g. 'EUR' (multi-currency orgs only)."
    )


# ---------------------------------------------------------------------------
# Assets
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. Result of Salesforce.get_asset(), get_assets() and iter_assets().
class SalesforceAssetResponseModel(SalesforceResponseModel):
    """A Salesforce asset (object Asset) - a product that a customer owns."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the asset ('02i...').")
    name: str | None = Field(default=None, alias="Name", description="Name of the asset.")
    account_id: str | None = Field(default=None, alias="AccountId", description="Salesforce ID of the account.")
    account: SalesforceAccountResponseModel | None = Field(
        default=None, alias="Account", description="The account, if its fields were read ('Account.Name')."
    )
    contact_id: str | None = Field(default=None, alias="ContactId", description="Salesforce ID of the contact.")
    product2_id: str | None = Field(default=None, alias="Product2Id", description="Salesforce ID of the product.")
    product2: SalesforceProductResponseModel | None = Field(
        default=None, alias="Product2", description="The product, if its fields were read ('Product2.ProductCode')."
    )
    serial_number: str | None = Field(default=None, alias="SerialNumber", description="Serial number.")
    status: str | None = Field(
        default=None, alias="Status", description="Status, e.g. 'Purchased', 'Shipped', 'Installed' or 'Obsolete'."
    )
    purchase_date: date | None = Field(default=None, alias="PurchaseDate", description="Purchase date.")
    install_date: date | None = Field(default=None, alias="InstallDate", description="Installation date.")
    usage_end_date: date | None = Field(default=None, alias="UsageEndDate", description="End of use (e.g. expiry).")
    quantity: float | None = Field(default=None, alias="Quantity", description="Quantity.")
    price: float | None = Field(default=None, alias="Price", description="Price paid, in the currency of the asset.")
    description: str | None = Field(default=None, alias="Description", description="Description of the asset.")
    owner_id: str | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency of the price (multi-currency orgs only)."
    )
    record_type_id: str | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )


# Search criteria of Salesforce.get_assets() and iter_assets(). The identifiers are alternatives (group "any"),
# product codes and statuses narrow the result.
class SalesforceAssetQueryModel(SalesforceQueryModel):
    """Search criteria for Salesforce assets - the identifiers are alternatives, the other criteria narrow it."""

    OBJECT_TYPE: ClassVar[str] = "Asset"
    ORDER_BY: ClassVar[str | None] = "Name"

    asset_ids: Annotated[list[SalesforceId] | None, SOQLCondition("Id", group="any")] = Field(
        default=None, description="Salesforce asset IDs ('02i...')."
    )
    account_ids: Annotated[list[SalesforceId] | None, SOQLCondition("AccountId", group="any")] = Field(
        default=None, description="Salesforce account IDs ('001...')."
    )
    account_names: Annotated[list[str] | None, SOQLCondition("Account.Name", group="any")] = Field(
        default=None, description="Exact account names (case-insensitive)."
    )
    account_name_contains: Annotated[str | None, SOQLCondition("Account.Name", group="any", operator="like")] = Field(
        default=None,
        min_length=3,
        description=(
            "A text the account name contains (case-insensitive, at least 3 characters) - catches all accounts "
            "of a customer, e.g. 'Burgenland'."
        ),
    )
    name_contains: Annotated[str | None, SOQLCondition("Name", operator="like")] = Field(
        default=None, description="A text the asset name contains (case-insensitive)."
    )
    serial_numbers: Annotated[list[str] | None, SOQLCondition("SerialNumber", group="any")] = Field(
        default=None, description="Serial numbers."
    )
    product_codes: Annotated[list[str] | None, SOQLCondition("Product2.ProductCode", criterion=False)] = Field(
        default=None, description="Only assets of these products (SKUs)."
    )
    statuses: Annotated[list[str] | None, SOQLCondition("Status", criterion=False)] = Field(
        default=None, description="Only assets with one of these statuses, e.g. ['Installed']."
    )


# Inherits from SalesforceCreateModel: the record of Salesforce.create_asset(). Salesforce requires an account or a
# contact for an asset.
class SalesforceAssetModel(SalesforceCreateModel):
    """Data of a new Salesforce asset - a product a customer owns. Fields that are not modelled can be set with their API name."""

    name: str = Field(alias="Name", min_length=1, max_length=255, description="Name of the asset.")
    account_id: SalesforceId | None = Field(
        default=None, alias="AccountId", description="Salesforce ID of the account."
    )
    contact_id: SalesforceId | None = Field(
        default=None, alias="ContactId", description="Salesforce ID of the contact."
    )
    product_id: SalesforceId | None = Field(
        default=None, alias="Product2Id", description="Salesforce ID of the product."
    )
    serial_number: str | None = Field(default=None, alias="SerialNumber", description="Serial number.")
    status: str | None = Field(
        default=None,
        alias="Status",
        description="Status, e.g. 'Purchased', 'Shipped', 'Installed', 'Registered' or 'Obsolete'.",
    )
    purchase_date: date | None = Field(default=None, alias="PurchaseDate", description="Purchase date.")
    install_date: date | None = Field(default=None, alias="InstallDate", description="Installation date.")
    quantity: float | None = Field(default=None, alias="Quantity", description="Quantity.")
    description: str | None = Field(default=None, alias="Description", description="Description of the asset.")

    record_type_id: SalesforceId | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency, e.g. 'EUR' (multi-currency orgs only)."
    )

    @model_validator(mode="after")
    def check_account_or_contact(self) -> Self:
        """Require an account or a contact - Salesforce refuses an asset without one."""

        if not self.account_id and not self.contact_id:
            message = "an asset needs an account_id or a contact_id"
            raise ValueError(message)

        return self

    # end method definition


# ---------------------------------------------------------------------------
# Quotes
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. Result of Salesforce.get_quote(), get_quotes() and iter_quotes(); also the
# related quote of quote lines ("Quote.Name").
class SalesforceQuoteResponseModel(SalesforceResponseModel):
    """A Salesforce quote (standard object Quote) - a price offer for an opportunity."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the quote ('0Q0...').")
    name: str | None = Field(default=None, alias="Name", description="Name of the quote.")
    quote_number: str | None = Field(default=None, alias="QuoteNumber", description="Quote number.")
    status: str | None = Field(
        default=None, alias="Status", description="Status, e.g. 'Draft', 'Presented', 'Accepted' or 'Denied'."
    )
    opportunity_id: str | None = Field(
        default=None, alias="OpportunityId", description="Salesforce ID of the opportunity."
    )
    opportunity: SalesforceOpportunityResponseModel | None = Field(
        default=None, alias="Opportunity", description="The opportunity, if its fields were read ('Opportunity.Name')."
    )
    account_id: str | None = Field(default=None, alias="AccountId", description="Salesforce ID of the account.")
    account: SalesforceAccountResponseModel | None = Field(
        default=None, alias="Account", description="The account, if its fields were read ('Account.Name')."
    )
    contact_id: str | None = Field(default=None, alias="ContactId", description="Salesforce ID of the contact.")
    expiration_date: date | None = Field(default=None, alias="ExpirationDate", description="Date the offer expires.")
    is_syncing: bool | None = Field(
        default=None, alias="IsSyncing", description="Whether the quote syncs its lines with the opportunity."
    )
    subtotal: float | None = Field(default=None, alias="Subtotal", description="Sum of the lines before discounts.")
    discount: float | None = Field(default=None, alias="Discount", description="Discount in percent.")
    total_price: float | None = Field(default=None, alias="TotalPrice", description="Total after line discounts.")
    grand_total: float | None = Field(
        default=None, alias="GrandTotal", description="Grand total in the currency of the quote (CurrencyIsoCode)."
    )
    description: str | None = Field(default=None, alias="Description", description="Description of the quote.")
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency of the amounts (multi-currency orgs only)."
    )
    record_type_id: str | None = Field(
        default=None, alias="RecordTypeId", description="Salesforce ID of the record type (orgs with record types)."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )
    pricebook2_id: str | None = Field(
        default=None, alias="Pricebook2Id", description="Salesforce ID of the price book."
    )
    tax: float | None = Field(default=None, alias="Tax", description="Tax amount.")
    line_item_count: int | None = Field(default=None, alias="LineItemCount", description="Number of lines.")


# Search criteria of Salesforce.get_quotes() and iter_quotes(). The identifiers are alternatives (group "any"),
# statuses and the creation window narrow the result. Orgs can have millions of quotes: narrow the search.
class SalesforceQuoteQueryModel(SalesforceQueryModel):
    """Search criteria for Salesforce quotes - the identifiers are alternatives, the other criteria narrow it."""

    OBJECT_TYPE: ClassVar[str] = "Quote"
    SORT_PROPERTIES: ClassVar[dict[str, str]] = {
        "created_date": "CreatedDate {direction}, Id {direction}",
        "last_modified_date": "LastModifiedDate {direction}, Id {direction}",
        "expiration_date": "ExpirationDate {direction} NULLS LAST, Id {direction}",
    }

    quote_ids: Annotated[list[SalesforceId] | None, SOQLCondition("Id", group="any")] = Field(
        default=None, description="Salesforce quote IDs ('0Q0...')."
    )
    quote_numbers: Annotated[list[str] | None, SOQLCondition("QuoteNumber", group="any")] = Field(
        default=None, description="Quote numbers."
    )
    opportunity_ids: Annotated[list[SalesforceId] | None, SOQLCondition("OpportunityId", group="any")] = Field(
        default=None, description="Salesforce opportunity IDs ('006...')."
    )
    account_ids: Annotated[list[SalesforceId] | None, SOQLCondition("AccountId", group="any")] = Field(
        default=None, description="Salesforce account IDs ('001...')."
    )
    account_names: Annotated[list[str] | None, SOQLCondition("Account.Name", group="any")] = Field(
        default=None, description="Exact account names (case-insensitive)."
    )
    account_name_contains: Annotated[str | None, SOQLCondition("Account.Name", group="any", operator="like")] = Field(
        default=None,
        min_length=3,
        description=(
            "A text the account name contains (case-insensitive, at least 3 characters) - catches all accounts "
            "of a customer, e.g. 'Burgenland'."
        ),
    )
    name_contains: Annotated[str | None, SOQLCondition("Name", operator="like")] = Field(
        default=None, description="A text the quote name contains (case-insensitive)."
    )
    statuses: Annotated[list[str] | None, SOQLCondition("Status", criterion=False)] = Field(
        default=None, description="Only quotes with one of these statuses, e.g. ['Accepted']."
    )
    created_within_days: Annotated[int | None, SOQLFixedCondition("CreatedDate = LAST_N_DAYS:{value}")] = Field(
        default=None, ge=1, description="Only quotes created in the last N days."
    )
    countries: Annotated[list[str] | None, SOQLCondition("Account.BillingCountry")] = Field(
        default=None,
        description=(
            "Billing countries of the account of the quote, as the org stores them (ISO codes in most orgs, "
            "e.g. ['AT', 'DE'])."
        ),
    )
    geographies: Annotated[list[str] | None, SOQLCondition("Opportunity.{sales_geography}")] = Field(
        default=None,
        description=(
            "Sales geographies of the opportunity of the quote, e.g. ['Americas']. Needs the field map key "
            "'sales_geography'."
        ),
    )
    markets: Annotated[list[str] | None, SOQLCondition("Opportunity.{sales_market}")] = Field(
        default=None,
        description="Sales markets of the opportunity of the quote, e.g. ['US East']. Needs the field map key 'sales_market'.",
    )
    sub_markets: Annotated[list[str] | None, SOQLCondition("Opportunity.{sales_sub_market}")] = Field(
        default=None,
        description=(
            "Sales sub-markets of the opportunity of the quote, e.g. ['ALPS']. Needs the field map key 'sales_sub_market'."
        ),
    )
    sales_teams: Annotated[list[str] | None, SOQLCondition("Opportunity.{sales_team}")] = Field(
        default=None, description="Sales teams of the opportunity of the quote. Needs the field map key 'sales_team'."
    )
    owner_names: Annotated[list[str] | None, SOQLCondition("Opportunity.Owner.Name")] = Field(
        default=None,
        description=(
            "Full names of the opportunity owner of the quote - the Client Executive (sales rep), e.g. ['Jane Doe']."
        ),
    )
    sort_by: Literal["created_date", "last_modified_date", "expiration_date"] = Field(
        default="created_date", description="Sort criterion."
    )
    sort_direction: Literal["asc", "desc"] = Field(default="desc", description="Sort direction, desc = newest first.")


# Inherits from SalesforceResponseModel. Result of Salesforce.get_quote_lines() and iter_quote_lines().
class SalesforceQuoteLineResponseModel(SalesforceResponseModel):
    """A product line of a quote (object QuoteLineItem)."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the line ('0QL...').")
    line_number: str | None = Field(default=None, alias="LineNumber", description="Number of the line.")
    quote_id: str | None = Field(default=None, alias="QuoteId", description="Salesforce ID of the quote.")
    quote: SalesforceQuoteResponseModel | None = Field(
        default=None, alias="Quote", description="The quote, if its fields were read ('Quote.Name')."
    )
    product2_id: str | None = Field(default=None, alias="Product2Id", description="Salesforce ID of the product.")
    product2: SalesforceProductResponseModel | None = Field(
        default=None, alias="Product2", description="The product, if its fields were read ('Product2.ProductCode')."
    )
    quantity: float | None = Field(default=None, alias="Quantity", description="Quantity.")
    unit_price: float | None = Field(default=None, alias="UnitPrice", description="Sales price per unit.")
    list_price: float | None = Field(default=None, alias="ListPrice", description="List price per unit.")
    discount: float | None = Field(default=None, alias="Discount", description="Discount in percent.")
    total_price: float | None = Field(
        default=None, alias="TotalPrice", description="Total price in the currency of the line (CurrencyIsoCode)."
    )
    description: str | None = Field(default=None, alias="Description", description="Description of the line.")
    currency_iso_code: str | None = Field(
        default=None, alias="CurrencyIsoCode", description="Currency of the amounts (multi-currency orgs only)."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )


# Search criteria of Salesforce.get_quote_lines() and iter_quote_lines(). All given criteria must match.
class SalesforceQuoteLineQueryModel(SalesforceQueryModel):
    """Search criteria for the product lines of quotes - all given criteria must match."""

    OBJECT_TYPE: ClassVar[str] = "QuoteLineItem"
    SORT_PROPERTIES: ClassVar[dict[str, str]] = {
        "quote_created_date": "Quote.CreatedDate {direction}, Id {direction}",
        "created_date": "CreatedDate {direction}, Id {direction}",
    }

    quote_ids: Annotated[list[SalesforceId] | None, SOQLCondition("QuoteId")] = Field(
        default=None, description="Salesforce quote IDs ('0Q0...')."
    )
    product_codes: Annotated[list[str] | None, SOQLCondition("Product2.ProductCode")] = Field(
        default=None, description="Product codes (SKUs)."
    )
    master_products: Annotated[list[str] | None, SOQLCondition("Product2.{master_product}")] = Field(
        default=None, description="P6 master products of the product. Needs the field map key 'master_product'."
    )
    created_within_days: Annotated[int | None, SOQLFixedCondition("Quote.CreatedDate = LAST_N_DAYS:{value}")] = Field(
        default=None, ge=1, description="Only lines of quotes created in the last N days."
    )
    sort_by: Literal["quote_created_date", "created_date"] | None = Field(
        default=None, description="Sort criterion - None = Salesforce's order."
    )
    sort_direction: Literal["asc", "desc"] = Field(default="desc", description="Sort direction, desc = newest first.")


# ---------------------------------------------------------------------------
# Object describe
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel, but ignores the fields it doesn't model: the describe result has ~60
# properties per field, of which a SOQL query needs a handful. Result of Salesforce.describe_object().
class SalesforceFieldResponseModel(SalesforceResponseModel):
    """A field of a Salesforce object (from the object describe), slimmed down to what a SOQL query needs."""

    model_config = ConfigDict(extra="ignore")

    name: str | None = Field(default=None, description="API name of the field, e.g. 'StageName'.")
    label: str | None = Field(default=None, description="Label of the field, e.g. 'Stage'.")
    type: str | None = Field(default=None, description="Data type, e.g. 'picklist', 'reference' or 'currency'.")
    custom: bool | None = Field(default=None, description="True for a custom field ('...__c'), else None.")
    groupable: bool | None = Field(default=None, description="Whether SOQL can group by this field.")
    filterable: bool | None = Field(default=None, description="Whether SOQL can filter on this field.")
    relationship_name: str | None = Field(
        default=None,
        alias="relationshipName",
        description="Name of the relationship of a lookup field, e.g. 'Account' for AccountId.",
    )
    reference_to: list[str] | None = Field(
        default=None, alias="referenceTo", description="The object types a lookup field refers to."
    )
    picklist_values: list[str] | None = Field(
        default=None, alias="picklistValues", description="The active values of a picklist field."
    )

    @field_validator("custom", mode="before")
    @classmethod
    def only_true(cls, value: object) -> object:
        """Keep the custom flag only for custom fields, so the (large) describe output stays small."""

        return True if value else None

    # end method definition

    @field_validator("reference_to", mode="before")
    @classmethod
    def drop_empty_list(cls, value: object) -> object:
        """Treat an empty list of referenced objects (any field that isn't a lookup) as not set."""

        return value or None

    # end method definition

    @field_validator("picklist_values", mode="before")
    @classmethod
    def active_values(cls, value: object) -> object:
        """Reduce the picklist entries of the describe ({"value": ..., "active": ...}) to the active values."""

        if not isinstance(value, list):
            return value
        values = [
            entry.get("value") if isinstance(entry, dict) else entry
            for entry in value
            if not isinstance(entry, dict) or entry.get("active", True)
        ]

        return values or None

    # end method definition


# ---------------------------------------------------------------------------
# Users, groups and profiles
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. Result of Salesforce.get_user().
class SalesforceUserResponseModel(SalesforceResponseModel):
    """A Salesforce user (object User)."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the user ('005...').")
    username: str | None = Field(default=None, alias="Username", description="Login name, e.g. 'jdoe@example.com'.")
    name: str | None = Field(default=None, alias="Name", description="Full name.")
    first_name: str | None = Field(default=None, alias="FirstName", description="First name.")
    last_name: str | None = Field(default=None, alias="LastName", description="Last name.")
    email: str | None = Field(default=None, alias="Email", description="Email address.")
    alias: str | None = Field(default=None, alias="Alias", description="Short name of the user.")
    title: str | None = Field(default=None, alias="Title", description="Job title.")
    department: str | None = Field(default=None, alias="Department", description="Department.")
    company_name: str | None = Field(default=None, alias="CompanyName", description="Company name.")
    is_active: bool | None = Field(default=None, alias="IsActive", description="Whether the user can log in.")
    profile_id: str | None = Field(default=None, alias="ProfileId", description="Salesforce ID of the profile.")
    time_zone_sid_key: str | None = Field(
        default=None, alias="TimeZoneSidKey", description="Time zone, e.g. 'America/Los_Angeles'."
    )
    locale_sid_key: str | None = Field(default=None, alias="LocaleSidKey", description="Locale, e.g. 'en_US'.")
    language_locale_key: str | None = Field(
        default=None, alias="LanguageLocaleKey", description="Language, e.g. 'en_US'."
    )
    email_encoding_key: str | None = Field(
        default=None, alias="EmailEncodingKey", description="Email encoding, e.g. 'ISO-8859-1'."
    )
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )
    user_role_id: str | None = Field(default=None, alias="UserRoleId", description="Salesforce ID of the role.")
    manager_id: str | None = Field(default=None, alias="ManagerId", description="Salesforce ID of the manager.")
    last_login_date: datetime | None = Field(default=None, alias="LastLoginDate", description="Time of the last login.")
    federation_identifier: str | None = Field(
        default=None, alias="FederationIdentifier", description="Federation ID for single sign-on (SAML)."
    )


# Inherits from SalesforceCreateModel: the user of Salesforce.add_user(), field definitions of update_user().
class SalesforceUserModel(SalesforceCreateModel):
    """Data of a new Salesforce user. Fields that are not modelled can be set with their API name.

    The password is set separately (Salesforce.update_user_password()). The profile is given by its ID or by its
    name (profile_name, resolved by Salesforce.add_user() - it is not sent to Salesforce).

    """

    username: str = Field(
        alias="Username", min_length=1, max_length=80, description="Login name in email format, unique in Salesforce."
    )
    email: str = Field(alias="Email", min_length=1, max_length=128, description="Email address.")
    first_name: str | None = Field(default=None, alias="FirstName", max_length=40, description="First name.")
    last_name: str = Field(alias="LastName", min_length=1, max_length=80, description="Last name.")
    alias: str | None = Field(
        default=None,
        alias="Alias",
        max_length=8,
        description="Short name (max. 8 characters). Defaults to the first letter of the first name plus the last name.",
    )
    title: str | None = Field(default=None, alias="Title", description="Job title.")
    department: str | None = Field(default=None, alias="Department", description="Department.")
    company_name: str | None = Field(default=None, alias="CompanyName", description="Company name.")
    profile_id: SalesforceId | None = Field(
        default=None, alias="ProfileId", description="Salesforce ID of the profile (see get_all_user_profiles())."
    )
    profile_name: str | None = Field(
        default="Standard User",
        exclude=True,
        description="Name of the profile, used if profile_id is not given. Defaults to 'Standard User'.",
    )
    time_zone_sid_key: str = Field(
        default="America/Los_Angeles", alias="TimeZoneSidKey", description="Time zone, e.g. 'Europe/Berlin'."
    )
    locale_sid_key: str = Field(default="en_US", alias="LocaleSidKey", description="Locale, e.g. 'de_DE'.")
    language_locale_key: str = Field(default="en_US", alias="LanguageLocaleKey", description="Language, e.g. 'de'.")
    email_encoding_key: str = Field(
        default="ISO-8859-1", alias="EmailEncodingKey", description="Email encoding, e.g. 'UTF-8'."
    )

    @model_validator(mode="after")
    def default_alias(self) -> Self:
        """Derive the alias as the Salesforce UI does: first letter of the first name plus the last name (8 chars).

        Salesforce requires an alias of at most 8 characters - the username (an email address) is too long.

        """

        if not self.alias:
            self.alias = ((self.first_name or "")[:1] + self.last_name).replace(" ", "")[:8]
        if not self.profile_id and not self.profile_name:
            message = "a user needs a profile_id or a profile_name"
            raise ValueError(message)

        return self

    # end method definition


# Inherits from SalesforceCreateModel: the group of Salesforce.add_group(), field definitions of update_group().
class SalesforceGroupModel(SalesforceCreateModel):
    """Data of a Salesforce public group (object Group). Fields that are not modelled can be set with their API name."""

    name: str = Field(alias="Name", min_length=1, max_length=40, description="Label of the group.")
    developer_name: str | None = Field(
        default=None,
        alias="DeveloperName",
        max_length=80,
        description="Unique API name of the group. Salesforce derives it from the name if not given.",
    )
    type: str | None = Field(
        default="Regular", alias="Type", description="Type, 'Regular' for a public group. Cannot be changed later."
    )
    does_include_bosses: bool | None = Field(
        default=None,
        alias="DoesIncludeBosses",
        description="Whether managers in the role hierarchy get access to the records shared with the group.",
    )
    does_send_email_to_members: bool | None = Field(
        default=None, alias="DoesSendEmailToMembers", description="Whether emails to the group reach its members."
    )


# Inherits from SalesforceResponseModel. Result of Salesforce.get_group().
class SalesforceGroupResponseModel(SalesforceResponseModel):
    """A Salesforce group (object Group) - a public group or a queue."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the group ('00G...').")
    name: str | None = Field(default=None, alias="Name", description="Name of the group.")
    developer_name: str | None = Field(default=None, alias="DeveloperName", description="API name of the group.")
    type: str | None = Field(default=None, alias="Type", description="Type, e.g. 'Regular' or 'Queue'.")
    owner_id: str | None = Field(default=None, alias="OwnerId", description="Salesforce ID of the owner.")


# Inherits from SalesforceResponseModel. Result of Salesforce.get_group_members().
class SalesforceGroupMemberResponseModel(SalesforceResponseModel):
    """A membership of a user or group in a Salesforce group (object GroupMember)."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the membership ('011...').")
    group_id: str | None = Field(default=None, alias="GroupId", description="Salesforce ID of the group.")
    user_or_group_id: str | None = Field(
        default=None, alias="UserOrGroupId", description="Salesforce ID of the member (a user or a group)."
    )


# Inherits from SalesforceResponseModel. Result of Salesforce.get_all_user_profiles(); the permission fields
# ("Permissions...") are extra fields (see get_field()).
class SalesforceProfileResponseModel(SalesforceResponseModel):
    """A Salesforce user profile (object Profile)."""

    id: str | None = Field(default=None, alias="Id", description="Salesforce ID of the profile ('00e...').")
    name: str | None = Field(default=None, alias="Name", description="Name, e.g. 'Standard User'.")
    description: str | None = Field(default=None, alias="Description", description="Description of the profile.")
    created_by_id: str | None = Field(default=None, alias="CreatedById", description="Salesforce ID of the creator.")
    created_date: datetime | None = Field(default=None, alias="CreatedDate", description="Creation time.")
    last_modified_by_id: str | None = Field(
        default=None, alias="LastModifiedById", description="Salesforce ID of the last modifier."
    )
    last_modified_date: datetime | None = Field(
        default=None, alias="LastModifiedDate", description="Time of the last change."
    )


# ---------------------------------------------------------------------------
# Results of the write methods
# ---------------------------------------------------------------------------


# Inherits from SalesforceResponseModel. An error entry of SalesforceSaveResultModel.
class SalesforceErrorResponseModel(SalesforceResponseModel):
    """An error that Salesforce reports for a record that it could not save."""

    status_code: str | None = Field(
        default=None, alias="statusCode", description="Error code, e.g. 'REQUIRED_FIELD_MISSING'."
    )
    message: str | None = Field(default=None, description="Error message.")
    fields: list[str] = Field(default_factory=list, description="The fields the error refers to.")


# Inherits from SalesforceResponseModel. Result of Salesforce.create_object(), the create_*() and add_*() methods
# and upsert_record().
class SalesforceSaveResultModel(SalesforceResponseModel):
    """The result of creating a Salesforce record - with the ID of the new record."""

    id: str | None = Field(default=None, description="Salesforce ID of the new record.")
    success: bool = Field(default=False, description="Whether the record was saved.")
    created: bool | None = Field(
        default=None, description="Upsert only: True if a new record was created, False if one was updated."
    )
    errors: list[SalesforceErrorResponseModel] = Field(default_factory=list, description="The errors, if any.")
