# Salesforce

The `Salesforce` class is the client for the
[Salesforce REST API](https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/intro_rest.htm):
records (users, groups, accounts, opportunities, …), SOQL queries and the
[Reports and Dashboards REST API](https://developer.salesforce.com/docs/atlas.en-us.api_analytics.meta/api_analytics/sforce_analytics_rest_api_intro.htm).

## Logging in

| Login                                  | Use case                                                                                | Constructor                                                          |
| -------------------------------------- | --------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| [Password flow](#password-flow)        | Demo orgs and integration users that have a Salesforce password                         | `Salesforce(base_url, client_id, client_secret, username, password)` |
| [Single sign-on](#single-sign-on-pkce) | Users of an org with SAML single sign-on (no Salesforce password), e.g. reading reports | `Salesforce(base_url, client_id, refresh_token=...)`                 |

Tokens are never written to the log. After a failed `authenticate()`, `last_error` holds Salesforce's error
code - `invalid_grant` means the refresh token was revoked or has expired: log in again in the browser.

### Password flow

```python
from pyxecm_customizer.salesforce import Salesforce

sf = Salesforce(
    base_url="https://<my-domain>.my.salesforce.com",
    client_id="<consumer key>",
    client_secret="<consumer secret>",
    username="admin@example.com",
    password="<password>",
)
sf.authenticate()
```

### Single sign-on (PKCE)

Once, in the user's own terminal: `oauth_pkce_login()` opens the login page in the browser, receives the
authorization code on `http://localhost:1717/OauthRedirect` and returns the tokens (no client secret).
Keep the **refresh token** in a secret store, e.g. the macOS Keychain:

```python
tokens = Salesforce.oauth_pkce_login(
    base_url="https://<my-domain>.my.salesforce.com",
    client_id="<client id of a connected app with PKCE and this callback>",
)
if "error" in tokens:
    raise SystemExit(f"login failed: {tokens['error']} {tokens['error_description']}")
refresh_token = tokens["refresh_token"]  # store it securely - never print or log it
```

From then on, no browser is needed:

```python
sf = Salesforce(base_url="https://<my-domain>.my.salesforce.com", client_id="<client id>", refresh_token=refresh_token)
if not sf.authenticate():
    print(sf.last_error)  # e.g. "invalid_grant" -> run the browser login again
if sf.refresh_token != refresh_token:
    ...  # the org rotates refresh tokens: store the new one
```

The connected app must allow PKCE without a client secret, the scopes `api refresh_token` and the callback URL.
The public app of the Salesforce CLI (client ID `PlatformCLI`, callback `http://localhost:1717/OauthRedirect`)
fits these defaults where the org allows it. `revoke()` logs out (revokes the refresh token).

## Reading data

### Records

The search methods take a query model with the criteria and return typed records - the same pattern as the
[SAP class](sap.md). The models are in `pyxecm_customizer.salesforce_models` (see
[Salesforce Models](salesforce-models.md)):

| Model                             | Used for                                                                                 |
| --------------------------------- | ---------------------------------------------------------------------------------------- |
| `Salesforce<Object>QueryModel`    | The search criteria of `get_<objects>()` / `iter_<objects>()`, plus `fields` and `limit` |
| `Salesforce<Object>ResponseModel` | The records returned by the read methods                                                 |
| `Salesforce<Object>Model`         | The data of a new record for `create_<object>()`                                         |
| `SalesforceSaveResultModel`       | The result of the `create_…()` and `add_…()` methods (ID of the new record)              |

Objects with searches: accounts, opportunities, opportunity lines, products, contacts, cases, contracts, assets,
quotes and quote lines. `get_<object>(id)` reads one record through its sObject REST resource.

```python
from pyxecm_customizer.salesforce_models import SalesforceOpportunityQueryModel

query = SalesforceOpportunityQueryModel(account_names=["Acme AG"], open_only=True, limit=50)
opportunities = sf.get_opportunities(query)
if opportunities is None:
    print("Reading the opportunities failed (see the log)")
else:
    for opportunity in opportunities:
        print(opportunity.name, opportunity.stage_name, opportunity.close_date, opportunity.amount)
```

- `get_<objects>(query)` returns a list (`None` on error); `iter_<objects>(query)` reads page by page and holds
  only one page in memory - after the loop, its `failed` attribute tells whether all records were read.
- Every search needs at least one identifier criterion (IDs, numbers, names); flags such as `open_only`, statuses
  and date windows only narrow it. Invalid criteria (e.g. a malformed Salesforce ID) raise
  `pydantic.ValidationError` when the model is created. `limit` is sent to Salesforce as `LIMIT`.
- The attributes are snake case (`stage_name`), their aliases the Salesforce field names (`StageName`); `str()`
  and `model_dump(by_alias=True)` use the Salesforce names. Fields that are not modelled - the org's custom fields
  included - are kept: `opportunity.get_field("Account.SAPCustomerNumber__c")`, and `record.custom_fields` returns
  the custom fields (`...__c`) of a record.
- **Custom fields** are read by the single getters (`get_account(id)` reads all fields) and by the searches when
  the query names them: `extra_fields=["Region__c", "Account.Segment__c"]` adds them to the default fields, `fields`
  replaces the default fields.
- **Org-specific fields** come from the `field_map` of the constructor (keys in `FIELD_MAP_KEYS`), e.g.
  `{"sap_customer_number": "SAPCustomerNumber__c", "ncv": "MCV__c"}`. They are added to the default fields, and
  the criteria that filter on them (e.g. `sap_numbers`) need their key.
- The REST API has no filter resource, so searches run a SOQL query that the class builds from the query model
  (names are checked, values quoted and escaped). All requests go through `do_request()`.

### SOQL

For queries no getter covers, `query_all()` runs SOQL as it is: it follows `nextRecordsUrl` until all records are
read and drops the `attributes` entries (`iter_query()` reads page by page). The results are dictionaries, as their
shape depends on the query:

```python
accounts = sf.query_all("SELECT Id, Name FROM Account WHERE Industry = 'Energy'")
# [{'Id': '001xx000003DGb1AAG', 'Name': 'Acme Corporation'}, ...]
```

### Reports

`describe_report()` returns the report's columns, filters and aggregates; `run_report()` runs it (asynchronously
by default, polling until it is done) - optionally with changed `reportMetadata`, e.g. another date range.
`report_rows()` turns the result into one dictionary per row (keyed by column label; a currency column gives
`<label>` = amount and `<label> Currency` = ISO code); `report_totals()` returns Salesforce's grand totals, a
control total for the rows read.

```python
import copy

REPORT = "00Oxx000000aBcDEAU"
metadata = copy.deepcopy(sf.describe_report(REPORT)["reportMetadata"])
metadata["standardDateFilter"] = {
    "column": "CLOSE_DATE", "durationValue": "CUSTOM", "startDate": "2026-04-01", "endDate": "2026-06-30",
}
result = sf.run_report(REPORT, metadata)
rows = Salesforce.report_rows(result)
totals = Salesforce.report_totals(result)
assert totals["all_data"] and totals["row_count"] == len(rows)
# rows[0] -> {'Account Name': 'Acme Corporation', 'Stage': 'Won and Closed',
#             'Contract Value (converted)': 12000.0, 'Contract Value (converted) Currency': 'USD', 'Contract Term (months)': 36, ...}
```

Limits of the Reports API: **at most 2,000 detail rows per run** (`report_totals(result)["all_data"]` is
`False` when rows were cut - split the run, e.g. by date range) and a limited number of runs per hour.
Running a report changes no data.

## Creating and changing records

`create_account()`, `create_product()`, `create_opportunity()`, `create_case()`, `create_contract()`,
`create_contact()` and `create_asset()` take a create model or a dictionary, which is validated against the model (required fields,
types, Salesforce IDs, dates - a timestamp is cut to its date) before anything is sent. They return a `SalesforceSaveResultModel` (`None` on error).
`create_object(object_type, data)` is the generic variant for payloads with Salesforce field names.

Custom fields of the org are set with their Salesforce API name - the models declare only the standard fields and
pass custom fields (`...__c`, also with a namespace such as `ns__Score__c`) and unmodelled standard fields on as
they are. Other unknown keys, e.g. a misspelled `acount_id`, are rejected:

```python
from pyxecm_customizer.salesforce_models import SalesforceAccountModel

result = sf.create_account(SalesforceAccountModel(name="Acme AG", industry="Banking", SAPCustomerNumber__c="4711"))
result = sf.create_account({"name": "Acme AG", "SAPCustomerNumber__c": "4711"})  # the same as a dictionary
if result:
    print(result.id)
```

Users and groups keep the `add_user()`, `add_group()` and `add_group_member()` names that the other pyxecm
classes (OTDS, OTCS, M365) use for them. `add_user()` takes a `SalesforceUserModel` (or a dictionary): the profile
is given by `profile_id` or `profile_name` (looked up), and the alias defaults to the first letter of the first name
plus the last name (Salesforce allows 8 characters). The password is set with `update_user_password()`.

`update_user(user_id, changes)` and `update_group(group_id, changes)` change individual fields: each value is
validated with the field definition of `SalesforceUserModel` / `SalesforceGroupModel` (attribute or Salesforce
names; custom fields with their API name; `None` clears a field), e.g.
`sf.update_user("005…", {"title": "Manager", "Region__c": "EMEA"})`.

Records of any object type:

| Method                                                            | What it does                                                                    |
| ----------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `update_record(object_type, record_id, changes)`                  | Changes individual fields (PATCH); `True` / `False`                             |
| `upsert_record(object_type, external_id_field, external_id, data)` | Updates the record with the external ID or creates one; `result.created` tells which |
| `delete_record(object_type, record_id)`                           | Deletes the record (recycle bin); `True` / `False`                              |

For the object types with a create model (`CREATE_MODELS`: Account, Product2, Opportunity, Case, Contract,
Contact, Asset, User, Group) the changes are validated with its field definitions; other object types (e.g.
custom objects) take Salesforce API names:

```python
sf.update_record("Opportunity", "006…", {"stage_name": "Closed Won", "close_date": "2026-12-31"})
result = sf.upsert_record("Account", "SAPCustomerNumber__c", "10013964", {"name": "SNCF RESEAU"})
sf.delete_record("Invoice__c", "a01…")
```

::: pyxecm_customizer.salesforce
