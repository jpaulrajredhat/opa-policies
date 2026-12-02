package sovereign.data_access

import future.keywords.in

default allow := false
default column_masks := null

admin { input.context.identity.groups[_] == "/datamesh-admin" }
member(root) { input.context.identity.groups[_] == root }
member(root) { startswith(input.context.identity.groups[_], concat("", [root, "/"])) }

catalog := input.action.resource.catalog.name
catalog := input.action.resource.schema.catalogName
catalog := input.action.resource.table.catalogName
catalog := input.action.resource.column.table.catalogName

permitted_catalog { catalog == "iceberg"; member("/mortgage") }
permitted_catalog { catalog == "postgres"; member("/fraud") }

allow { admin }
allow { input.action.operation == "ExecuteQuery"; member("/mortgage") }
allow { input.action.operation == "ExecuteQuery"; member("/fraud") }
allow { input.action.operation == "ShowCatalogs"; member("/mortgage") }
allow { input.action.operation == "ShowCatalogs"; member("/fraud") }
allow {
    permitted_catalog
    input.action.operation in {"AccessCatalog", "FilterCatalogs", "ShowSchemas", "FilterSchemas", "ShowTables", "FilterTables", "ShowColumns", "FilterColumns", "SelectFromColumns", "GetRowFilters", "GetColumnMask", "AccessSchema", "AccessTable", "DescribeTable"}
}

# Fail closed for the protected table if no approved region is assigned.
protected_table(t) { t.catalogName == "postgres"; t.schemaName == "public"; t.tableName == "credit_card_transactions_combined" }
# Explicit allowlist; extend only after reviewing actual data values.
approved_regions := {"NA", "EU", "APAC"}
regions[r] { some r in approved_regions; input.context.identity.groups[_] == sprintf("/fraud/%s", [r]) }
row_filters[{"expression": "FALSE"}] {
    not admin
    protected_table(input.action.resource.table)
    count(regions) == 0
}
row_filters[{"expression": expr}] {
    not admin
    protected_table(input.action.resource.table)
    count(regions) > 0
    values := sort([sprintf("'%s'", [r]) | r := regions[_]])
    expr := sprintf("region IN (%s)", [concat(", ", values)])
}
# NULL is type-compatible for masking, unlike a string literal for numeric IDs.
column_masks := {"expression": "NULL"} {
    not admin
    protected_table(input.action.resource.column.table)
    input.action.resource.column.columnName in {"card_number", "customer_id"}
}
