# Review firewall policy snapshots

Open **Firewall policies** as an Analyst or Administrator. Paste each JSON
document into **Import a snapshot** and select **Import snapshot**. In the
comparison form, choose two versions of the same policy and select **Compare versions**.

Try the [baseline](examples/firewall-policy-before.json) and
[reviewed](examples/firewall-policy-after.json) synthetic exports. They show a
rule insertion, removal, edit, reorder, and ACL membership changes. Use
synthetic snapshots in a portfolio workspace, and keep operational policy
snapshots in a private workspace with controlled Analyst access.

## Version 1 format

| Field | Format |
| --- | --- |
| `schema_version` | `1` |
| `policy` | Stable proxy or policy identifier |
| `version` | Unique version label within the policy |
| `exported_at` | ISO 8601 timestamp with UTC offset |
| `rules` | Ordered access rules with a stable `id`, `action` of `allow` or `deny`, and `conditions` tokens |
| `acls` | Named groups with `name`, `type`, and a list of string `entries` |

Use the ordered Squid `http_access` rules for `rules`. Assign an ID once for
each rule and reuse it across versions to identify edits. Keep the condition
tokens in their original order, including negation such as `!Safe_ports`.
Use the ACL names from the policy for `acls`, including the domain, port, or MAC
lists maintained by the companion proxy tool. Include a group when its members
are relevant to the review. Squid built-ins can appear as condition tokens.

The API accepts up to 64 KiB, 100 rules, and 50 ACL groups per snapshot. ACL
entries are compared by membership. Access rules are compared by ID, and order
changes compare the relative order of rules present in both versions. Adding a
rule between two existing rules leaves their relative order intact.

Reimporting the same policy version with the same normalized content is safe.
Use a new version label for different content. The dashboard records the
export timestamp, authenticated importer, and import timestamp. The comparison
is a record of differences between the exports. Keep policy syntax validation
and release checks in the Squid operator workflow.
