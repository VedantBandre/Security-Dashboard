# Review Squid firewall policies

Open **Firewall policies** as an Analyst or Administrator. **Saved policies** shows the rules and access lists for the selected version. The web app lists up to 25 snapshots. **New Squid draft** starts a separate proposal using the domain, port and device lists from [Proxy-Based-Firewall](https://github.com/VedantBandre/Proxy-Based-Firewall). An empty workspace starts with that example.

## Try a request

Select **Inventory**. In the E Corp example, switch between warehouse-proxy v17 and v18. The request to `inventory.ecorp.example` from `192.0.2.88` falls through to default-deny in v17. The new `192.0.2.80/28` entry matches that address in v18. The highlighted rule, list entry and decision update as you edit the request. This is a simulation. It sends no traffic, performs no DNS lookups and cannot establish whether a real sign-in or connection succeeded.

[Saved policy and request test](screenshots/firewall-review.png) · [Squid draft](screenshots/firewall-draft.png)

## Create and compare versions

1. Choose **New Squid draft** or **Edit as new version**. A draft preserves the original rule IDs, condition order and negations. Move rules with the up and down buttons. An unconditional rule placed first makes later rules unreachable.
2. Replace the sample entries with one value per line. Blank lines and lines beginning with `#` are ignored. Try **Inventory**, **Blocked site** and **Other client** on the starter policy. Its first rule denies listed destinations. The next allows a request only if both its destination port and the supplied device MAC match. The final rule denies everything else.
3. Give this proposal its own policy and version and select **Save snapshot**. On the web this sends the policy to your workspace. Use only fictional data in portfolio demos. Offline practice drafts disappear when you leave. Saving in **This computer** writes to the local workspace. No action updates a proxy or invokes the companion management API.
4. Save a second version under the same policy and open **Compare versions**. Choose **Before** and **After** to see changes. To preserve the comparison with an investigation, open the case and use **Linked evidence**. Identify proposals as drafts when attaching them.

## Convert the companion project's lists

Work with authorized UTF-8 copies in a private folder outside the repository. From the repository root, use the same Node installation as the frontend. The [converter](../scripts/squid-snapshot.mjs) has no package dependencies.

```sh
node scripts/squid-snapshot.mjs /path/to/list-copies proxy-proposal v1 /path/to/private/proxy-v1.json
```

The folder must contain three regular files, each at most 64 KiB, with at least one valid entry. The converter creates a new file without overwriting an existing one. Keep it private. These are sensitive policy records.

| File | List | Example |
| --- | --- | --- |
| `ban_domains.txt` | `ban_domains` | `.blocked.example.test` |
| `allowed_ports.txt` | `allowed_ports` | `443` or `8000-8080` |
| `allowed_mac.txt` | `allowed_macs` | `02:00:00:00:00:88` |

The converter uses the three starter rules above. Lists alone cannot reconstruct the order, includes or exceptions of a deployed `squid.conf`. To review an actual policy, supply the original ordered rules and corresponding lists in the format below. On the web, paste the document into **Import JSON** and choose **Import snapshot**. On Fedora, choose **This computer → Firewall policies → Import snapshot** and review the preview before saving.

## Simulation coverage

The evaluator models an ordered subset of Squid [http_access](https://www.squid-cache.org/Doc/config/http_access/) and [ACLs](https://www.squid-cache.org/Doc/config/acl/). All conditions in one rule must match. A leading `!` negates a condition. The first matching rule decides. Supported lists include ASCII destination domains (a leading dot includes the apex and subdomains), ports and inclusive ranges, device MAC addresses, and IPv4 client addresses or CIDR networks. `all` matches every request. Only fields referenced by the rules affect the result.

Missing or unsupported conditions that could change the decision, an invalid required field, or reaching the end without an explicit match produce **Undetermined**. The simulator preserves unsupported lists for comparison. Squid remains responsible for policy validation and enforcement.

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
