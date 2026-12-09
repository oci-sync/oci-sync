# Vulnerabilities in OCI Sync's own images

Every pull request and every release scans the image with Trivy. CI fails on a
critical or high vulnerability that has a fix. A daily workflow rescans the
supported releases and opens an issue, labeled `rescan`, for each new critical
or high CVE.

## Supported versions

The latest patch release of the two most recent minor versions, read from the
`vX.Y.Z` tags.

## Not exploitable: the VEX file

When a CVE cannot be exploited in OCI Sync, record why in
[oci-sync.openvex.json](oci-sync.openvex.json) ([OpenVEX](https://github.com/openvex/spec)).
Every scan uses this file, and every release publishes it. Name the product by
the vulnerable package's purl, so that the statement matches local builds and
published images alike. Bump `version` and `timestamp` with each change.

```json
{
  "vulnerability": {"name": "CVE-2026-12345"},
  "products": [{"@id": "pkg:golang/example.com/module@v1.2.3"}],
  "status": "not_affected",
  "justification": "vulnerable_code_not_in_execute_path",
  "impact_statement": "OCI Sync never calls the vulnerable function."
}
```

## Verifying a release

See [SECURITY.md](../SECURITY.md#verifying-a-release): signatures and attestations.
