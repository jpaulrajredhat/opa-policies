package sovereign.data_access

request(groups, op, resource) := {"context": {"identity": {"user": "admin", "groups": groups}}, "action": {"operation": op, "resource": resource}}
table_resource := {"table": {"catalogName": "postgres", "schemaName": "public", "tableName": "credit_card_transactions_combined"}}
test_admin_group { allow with input as request(["/datamesh-admin"], "DropTable", table_resource) }
test_username_not_admin { not allow with input as request([], "DropTable", table_resource) }
test_fraud_read { allow with input as request(["/fraud/US"], "SelectFromColumns", table_resource) }
test_fraud_no_write { not allow with input as request(["/fraud/US"], "InsertIntoTable", table_resource) }
test_mortgage_no_fraud { not allow with input as request(["/mortgage"], "SelectFromColumns", table_resource) }
test_prefix_collision { not allow with input as request(["/fraudulent"], "SelectFromColumns", table_resource) }
test_missing_region { row_filters == {{"expression": "FALSE"}} with input as request(["/fraud"], "GetRowFilters", table_resource) }
test_region { row_filters == {{"expression": "region IN ('US')"}} with input as request(["/fraud/US"], "GetRowFilters", table_resource) }
