---
name: oracle-change-review
description: Validate and prepare an authorized Oracle change for browser approval, then inspect execution or reconciliation status.
metadata:
  version: "1.0.0"
---

1. Confirm the exact connection and schema-qualified target object with
   `list_connections` and `get_connection`. Use database grants and the
   gateway's policy to determine whether the operation is available.
2. Use `validate_change` to classify one statement. If the user asks for a
   draft, use `prepare_change` with justification, binds, and a row
   ceiling when applicable. Present the exact proposal and its warnings.
3. Once the user asks to submit, call `request_approval` with the request
   ID and direct the reviewer to the browser portal. Read the current
   state with `get_change_request`. Production approval requires a
   reviewer other than the requester.
4. Successful approval records a decision. Execution is a separate
   `execute_approved_change` call using the same request ID. Use it only
   when requested, permitted, and supported by deployment policy. The
   production deployment rejects production execution.
5. Read back the outcome. For `execution_unknown` or a lost response,
   follow [the review reference](references/reconciliation.md).
